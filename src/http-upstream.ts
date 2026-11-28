import { request } from 'node:http';
import { pipeline } from 'node:stream/promises';
import type { Request, Response } from 'express';
import { readBearer } from './config.js';
import type { UpstreamConfig } from './config.js';
import type { Principal } from './oauth.js';

const requestHeaders = ['accept', 'content-type', 'mcp-session-id', 'mcp-protocol-version', 'last-event-id'] as const;
const responseHeaders = ['content-type', 'mcp-session-id', 'mcp-protocol-version', 'allow', 'retry-after'] as const;
const sessionAge = 60 * 60_000;

export class HttpUpstream {
  private readonly token?: string;
  private readonly sessions = new Map<string, { grant: string; expires: number }>();

  constructor(private readonly config: UpstreamConfig, private readonly now: () => number) {
    this.token = config.bearerTokenFile ? readBearer(config.bearerTokenFile) : undefined;
  }

  async handle(req: Request, res: Response, principal: Principal) {
    const incomingSession = req.get('mcp-session-id');
    const session = incomingSession && this.sessions.get(incomingSession);
    if (incomingSession && (!session || session.grant !== principal.grantId || session.expires <= this.now())) {
      res.status(404).json({ error: 'mcp_session_not_found' });
      return;
    }
    const body = Buffer.isBuffer(req.body) ? req.body : undefined;
    const headers: Record<string, string | number> = {};
    for (const name of requestHeaders) {
      const value = req.get(name);
      if (value) headers[name] = value;
    }
    if (this.token) headers.Authorization = 'Bearer ' + this.token;
    if (body) headers['Content-Length'] = body.length;

    await new Promise<void>((resolve) => {
      const done = () => {
        clearTimeout(connectTimeout);
        clearTimeout(expires);
        resolve();
      };
      const upstream = request(this.config.endpoint, { method: req.method, headers }, async (reply) => {
        clearTimeout(connectTimeout);
        try {
          if (reply.statusCode === 401 || !reply.statusCode || (reply.statusCode >= 300 && reply.statusCode < 400)) {
            reply.resume();
            res.status(502).json({ error: 'upstream_access_failed' });
            return;
          }
          const now = this.now();
          for (const [id, value] of this.sessions) if (value.expires <= now) this.sessions.delete(id);
          const id = reply.headers['mcp-session-id'] ?? incomingSession;
          if (typeof id === 'string' && reply.statusCode < 300) {
            if (req.method === 'DELETE') this.sessions.delete(id);
            else if (id.length <= 256 && (this.sessions.size < 1000 || this.sessions.has(id))) {
              this.sessions.set(id, { grant: principal.grantId, expires: now + sessionAge });
            }
          }
          res.status(reply.statusCode);
          for (const name of responseHeaders) {
            const value = reply.headers[name];
            if (value) res.setHeader(name, value);
          }
          if (reply.headers['content-type']?.startsWith('text/event-stream')) res.flushHeaders();
          await pipeline(reply, res);
        } catch {
          if (!res.headersSent) res.status(502).json({ error: 'upstream_unavailable' });
        } finally {
          done();
        }
      });
      const connectTimeout = setTimeout(() => upstream.destroy(new Error('upstream_timeout')), 15_000);
      const expires = setTimeout(() => upstream.destroy(), Math.max(1, principal.expires - this.now()));
      upstream.on('error', () => {
        if (!res.headersSent) res.status(502).json({ error: 'upstream_unavailable' });
        else res.destroy();
        done();
      });
      res.once('close', () => { upstream.destroy(); done(); });
      upstream.end(body);
    });
  }
}
