import { lookup } from 'node:dns/promises';
import { request } from 'node:https';
import { isIP } from 'node:net';
import ipaddr from 'ipaddr.js';
import { z } from 'zod';
import { matchesSecret, newToken, sha256 } from './credentials.js';
import type { State } from './state.js';

export const clientAuthMethods = ['none', 'client_secret_basic', 'client_secret_post'] as const;
const allowedGrants = ['authorization_code', 'refresh_token'] as const;
const maxMetadataLength = 32 * 1024;
export const isLoopback = (host: string) => ['localhost', '127.0.0.1', '[::1]'].includes(host);

function validRedirect(value: string): boolean {
  try {
    const url = new URL(value);
    return /^https?:\/\//.test(value) && !/[\s\\#]/.test(value) && !url.username && !url.password
      && (url.protocol === 'https:' || (url.protocol === 'http:' && isLoopback(url.hostname)));
  } catch {
    return false;
  }
}

const clientInput = z.object({
  client_name: z.string().trim().min(1).max(160).optional(),
  redirect_uris: z.array(z.string().max(2048).refine(validRedirect)).min(1).max(10),
  token_endpoint_auth_method: z.enum(clientAuthMethods).default('none'),
  grant_types: z.array(z.enum(allowedGrants)).min(1).max(2).default([...allowedGrants]),
  response_types: z.array(z.literal('code')).length(1).default(['code']),
});
type ClientMetadata = z.infer<typeof clientInput>;

export interface OAuthClient {
  id: string;
  metadata: ClientMetadata;
  secretHash: string | null;
}

export function validateRedirect(client: OAuthClient, value: string): boolean {
  if (!validRedirect(value)) return false;
  if (client.metadata.redirect_uris.includes(value)) return true;
  const supplied = new URL(value);
  if (supplied.protocol !== 'http:' || !isLoopback(supplied.hostname)) return false;
  // Native apps select an ephemeral callback port on a registered loopback address.
  return client.metadata.redirect_uris.some((candidate) => {
    const registered = new URL(candidate);
    return registered.protocol === 'http:' && registered.hostname === supplied.hostname
      && registered.pathname === supplied.pathname && registered.search === supplied.search;
  });
}

function metadataUrl(id: string): URL {
  const url = new URL(id);
  if (id.length > 2048 || url.protocol !== 'https:' || url.username || url.password
    || id.includes('#') || url.pathname === '/' || url.port || !url.hostname.includes('.')
    || isIP(url.hostname) || /[\s\\]/.test(id)) {
    throw new Error('invalid_client');
  }
  return url;
}

export function isPublicAddress(address: string): boolean {
  if (!ipaddr.isValid(address)) return false;
  const ip = ipaddr.process(address);
  if (ip.range() !== 'unicast') return false;
  if (ip.kind() === 'ipv6') return ip.toByteArray()[0]! >> 5 === 1;
  const [first, second, third] = ip.toByteArray();
  return !(first === 192 && second === 0 && (third === 0 || third === 2))
    && !(first === 192 && second === 88 && third === 99)
    && !(first === 198 && second === 51 && third === 100)
    && !(first === 203 && second === 0 && third === 113);
}

async function fetchMetadata(url: URL): Promise<{ raw: unknown; maxAge: number }> {
  let timer: NodeJS.Timeout | undefined;
  const records = await Promise.race([
    lookup(url.hostname, { all: true }),
    new Promise<never>((_, reject) => {
      timer = setTimeout(() => reject(new Error('invalid_client')), 2500);
      timer.unref();
    }),
  ]).finally(() => clearTimeout(timer));
  const address = records[0];
  if (!address || records.some(({ address }) => !isPublicAddress(address))) throw new Error('invalid_client');

  return new Promise((resolve, reject) => {
    const call = request(url, {
      headers: { Accept: 'application/json' },
      family: address.family,
      lookup: (_host, _options, callback) => callback(null, address.address, address.family),
      signal: AbortSignal.timeout(4500),
      agent: false,
    }, (response) => {
      const type = response.headers['content-type'] ?? '';
      if (response.statusCode !== 200 || !/^application\/(?:[a-z0-9.-]+\+)?json(?:;|$)/i.test(type)) {
        response.destroy();
        reject(new Error('invalid_client'));
        return;
      }
      const chunks: Buffer[] = [];
      let size = 0;
      response.on('data', (chunk: Buffer) => {
        size += chunk.length;
        if (size > maxMetadataLength) {
          response.destroy(new Error('invalid_client'));
          return;
        }
        chunks.push(chunk);
      });
      response.on('error', reject);
      response.on('end', () => {
        try {
          const control = response.headers['cache-control'] ?? '';
          const maxAge = /(?:^|,)\s*(?:no-store|no-cache)\b/i.test(control) ? 0
            : Math.min(300, Number(/(?:^|,)\s*max-age=(\d+)/i.exec(control)?.[1] ?? 60));
          resolve({ raw: JSON.parse(Buffer.concat(chunks).toString('utf8')), maxAge });
        } catch {
          reject(new Error('invalid_client'));
        }
      });
    });
    call.on('error', reject);
    call.end();
  });
}

export class OAuthClients {
  private readonly metadataCache = new Map<string, { client: OAuthClient; expires: number }>();

  constructor(private readonly state: State, private readonly now: () => number) {}

  register(raw: unknown) {
    const input = clientInput.safeParse(raw);
    if (!input.success || !input.data.grant_types.includes('authorization_code')) return;
    const id = newToken(24);
    const issued = Math.floor(this.now() / 1000);
    const secret = input.data.token_endpoint_auth_method === 'none' ? undefined : newToken();
    this.state.storeClient(id, JSON.stringify(input.data), secret ? sha256(secret) : null, this.now());
    return {
      ...input.data, client_id: id, client_id_issued_at: issued,
      ...(secret ? { client_secret: secret, client_secret_expires_at: 0 } : {}),
    };
  }

  async get(id: string): Promise<OAuthClient | undefined> {
    if (/^[A-Za-z0-9_-]{32}$/.test(id)) {
      const registration = this.state.getClient(id, this.now());
      return registration && { id, metadata: JSON.parse(registration.document), secretHash: registration.secretHash };
    }
    if (!id.startsWith('https://')) return;
    const cached = this.metadataCache.get(id);
    if (cached && cached.expires > this.now()) return cached.client;
    try {
      const { raw, maxAge } = await fetchMetadata(metadataUrl(id));
      const content = z.object({ client_id: z.literal(id), client_name: z.string().trim().min(1) }).safeParse(raw);
      const input = clientInput.safeParse(raw);
      if (!content.success || !input.success || input.data.token_endpoint_auth_method !== 'none'
        || !input.data.grant_types.includes('authorization_code')) return;
      const client = { id, metadata: input.data, secretHash: null };
      if (maxAge > 0) {
        if (this.metadataCache.size >= 256) this.metadataCache.delete(this.metadataCache.keys().next().value!);
        this.metadataCache.set(id, { client, expires: this.now() + maxAge * 1000 });
      }
      return client;
    } catch {
      return;
    }
  }
}

export function checkClientSecret(client: OAuthClient, method: string, candidate: string | undefined) {
  return client.metadata.token_endpoint_auth_method === method
    && (method === 'none' ? !candidate
      : !!candidate && !!client.secretHash && matchesSecret(sha256(candidate), client.secretHash));
}
