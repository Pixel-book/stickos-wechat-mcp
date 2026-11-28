import { lookup } from 'node:dns/promises';
import { request } from 'node:https';
import { isPublicAddress } from './oauth-clients.js';

interface WebhookResponse {
  status: number;
  body: string;
  retryAfter?: string;
}

export type WebhookPost = (url: URL, body: string, headers: Record<string, string>,
  permitted: () => boolean, signal: AbortSignal) => Promise<WebhookResponse>;

export const postEventWebhook: WebhookPost = async (url, body, headers, permitted, signal) => {
  const budget = AbortSignal.any([signal, AbortSignal.timeout(6000)]);
  let timer: NodeJS.Timeout | undefined;
  const addresses = await Promise.race([
    lookup(url.hostname, { all: true }),
    new Promise<never>((_, reject) => {
      timer = setTimeout(() => reject(new Error('callback_dns_timeout')), 2500);
      timer.unref();
    }),
  ]).finally(() => clearTimeout(timer));
  const target = addresses[0];
  if (!target || addresses.some(({ address }) => !isPublicAddress(address)) || !permitted()) {
    throw new Error('callback_unavailable');
  }
  budget.throwIfAborted();

  return await new Promise((resolve, reject) => {
    const call = request(url, {
      method: 'POST', headers: { ...headers, 'Content-Length': Buffer.byteLength(body) },
      family: target.family, lookup: (_host, _options, done) => done(null, target.address, target.family),
      signal: budget, agent: false,
    }, response => {
      const chunks: Buffer[] = [];
      let size = 0;
      // For permanent or transient failures only the HTTP status and retry delay are needed.
      const status = response.statusCode ?? 0;
      if (status < 200 || status >= 300) {
        resolve({ status, body: '', retryAfter: response.headers['retry-after'] });
        response.destroy();
        return;
      }
      response.on('error', reject);
      response.on('data', (chunk: Buffer) => {
        size += chunk.length;
        if (size > 4096) response.destroy(new Error('callback_response_too_large'));
        else chunks.push(chunk);
      });
      response.on('end', () => resolve({ status, body: Buffer.concat(chunks).toString('utf8') }));
    });
    call.on('error', reject);
    call.on('socket', socket => socket.once('secureConnect', () => {
      // Consent can change during DNS or the TLS handshake.
      if (budget.aborted || !permitted()) call.destroy(new Error('callback_unavailable'));
      else call.end(body);
    }));
  });
};
