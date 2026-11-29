import { existsSync, realpathSync } from 'node:fs';
import { createServer } from 'node:http';
import { pathToFileURL } from 'node:url';
import { json, raw } from 'express';
import express from 'express';
import type { ErrorRequestHandler } from 'express';
import { readConfig } from './config.js';
import type { AuthConfig, HubConfig } from './config.js';
import { sha256 } from './credentials.js';
import { clientDiagnostics } from './client-diagnostics.js';
import { HttpUpstream } from './http-upstream.js';
import { OAuth } from './oauth.js';
import type { Resource } from './oauth.js';
import { State } from './state.js';
import { Wechat } from './wechat.js';
import { WechatAccounts } from './wechat-account.js';
import type { WebhookPost } from './wechat-event-transport.js';
import { maxWechatRequestBytes } from './wechat-media.js';
import { WxLogin } from './wechat-login.js';
import { handleWechatMcp } from './wechat-mcp-http.js';
import { WxNotifications } from './wechat-notifications.js';
import { createWechatPortal } from './wechat-portal.js';

export function createHub(config: HubConfig, auth: AuthConfig, now = Date.now, eventPost?: WebhookPost) {
  const state = new State(config.statePath);
  const app = express();
  const cors = new Set([config.publicOrigin, ...config.corsOrigins]);
  const makeResource = (name: string, label: string, scopes: string[], path = '/' + name + '/mcp'): Resource => ({
    name, label, path, url: config.publicOrigin + path,
    scopes: [...scopes, 'offline_access'], requiredScope: scopes[0]!,
  });
  const resources: Resource[] = [];
  const backends = new Map(config.upstreams.map((item) => [item.name, new HttpUpstream(item, now)]));
  const wechatAccounts = config.wechat?.management ? new WechatAccounts(config.wechat, now) : undefined;
  const wechatLogin = wechatAccounts ? new WxLogin(config.wechat?.management?.loginBroker, now) : undefined;
  const notifyConfig = config.wechat?.management?.notifications;
  const notifications = notifyConfig && wechatAccounts && wechatLogin
    ? new WxNotifications(notifyConfig, wechatAccounts, wechatLogin, config.publicOrigin, now) : undefined;
  const wechatRoutes = new Map<string, Wechat>();
  const wechatByAccount = new Map<string, Wechat>();
  function addWechat(wechat: Wechat) {
    resources.push(wechat.resource);
    wechatRoutes.set(wechat.resource.path, wechat);
    if (wechat.account) wechatByAccount.set(wechat.account.id, wechat);
  }
  if (config.wechat) {
    const native = config.wechat;
    const sendScope = 'wechat:send';
    const primary = { ...makeResource('wechat', '微信小号', ['wechat:read', sendScope]), issuerPath: '/oauth/wechat', wechat: { sendScope } };
    addWechat(new Wechat(native, state, auth.tokenSecret, now, primary, wechatAccounts?.primary, wechatLogin, eventPost));
    for (const { accountId, tokenFile, remote } of native.management?.additionalAccounts ?? []) {
      const account = wechatAccounts!.entries.get(accountId)!;
      const enrollment = account.vault.remoteEnrollment(remote?.allowSend);
      if (!enrollment) continue;
      const { id: key, send } = enrollment;
      const scopes = [`wechat:${key}:read`];
      const sendScope = send ? `wechat:${key}:send:${send}` : undefined;
      if (sendScope) scopes.push(sendScope);
      const path = `/wechat/accounts/${key}/mcp`;
      const resource = { ...makeResource('wechat-account-' + key, '微信独立账号 ' + key.slice(0, 8), scopes, path),
        wechat: { sendScope } };
      addWechat(new Wechat({ ...native, accountId, tokenFile, sendWhitelist: [] }, state, auth.tokenSecret, now,
        resource, account, wechatLogin, eventPost));
    }
  }
  resources.push(...config.upstreams.map((item) => makeResource(item.name, item.label, [item.scope])));
  const oauth = new OAuth(config, auth, state, resources, now);

  app.disable('x-powered-by');
  app.enable('strict routing');
  app.enable('case sensitive routing');
  app.set('trust proxy', false);
  if (config.clientDiagnosticsUntil) app.use(clientDiagnostics(resources, Date.parse(config.clientDiagnosticsUntil), now));
  const hosts = new Set([new URL(config.publicOrigin).host, '127.0.0.1:' + config.port]);
  app.use((req, res, next) => {
    if (!req.headers.host || !hosts.has(req.headers.host.toLowerCase())) {
      res.status(421).json({ error: 'invalid_host' });
      return;
    }
    const origin = req.get('origin');
    res.vary('Origin');
    if (origin && cors.has(origin)) {
      res.set({
        'Access-Control-Allow-Origin': origin,
        'Access-Control-Expose-Headers': 'WWW-Authenticate, Mcp-Session-Id, Mcp-Protocol-Version',
      });
    } else if (origin && (req.path.endsWith('/mcp') || req.method === 'OPTIONS')) {
      res.status(403).json({ error: 'invalid_origin' });
      return;
    }
    if (req.method === 'OPTIONS' && (req.path.startsWith('/oauth/') || req.path.startsWith('/.well-known/')
      || resources.some((item) => item.path === req.path))) {
      res.set({
        'Access-Control-Allow-Methods': 'GET, POST, DELETE, OPTIONS',
        'Access-Control-Allow-Headers': 'Authorization, Content-Type, Mcp-Session-Id, Mcp-Protocol-Version, Last-Event-ID',
        'Access-Control-Max-Age': '300',
      }).sendStatus(204);
      return;
    }
    next();
  });
  app.get('/healthz', (_req, res) => res.set('Cache-Control', 'no-store').json({ ready: true }));
  app.use(oauth.router);
  const portal = wechatAccounts && wechatLogin
    ? createWechatPortal(config, auth, state, wechatAccounts, wechatByAccount, wechatLogin, (req) => oauth.network(req), now) : undefined;
  if (portal) app.use('/wechat/manage', portal.router);

  for (const resource of resources) {
    const wechat = wechatRoutes.get(resource.path);
    const parse = wechat ? json({ limit: maxWechatRequestBytes })
      : raw({ limit: '10mb', type: () => true, inflate: false });
    app.all(resource.path, async (req, res, next) => {
      const started = now();
      let actor: string | undefined;
      res.once('finish', () => {
        console.log(JSON.stringify({ event: 'mcp_access', resource: resource.name, method: req.method,
          status: res.statusCode, elapsedMs: Math.max(0, now() - started), client: actor }));
      });
      const bearer = /^Bearer ([A-Za-z0-9._~-]{1,8192})$/i.exec(req.get('authorization') ?? '');
      if (!bearer) return oauth.challenge(resource, res, req.get('authorization') ? 'invalid_token' : undefined);
      const principal = await oauth.access(bearer[1]!, resource);
      if (!principal) return oauth.challenge(resource, res, 'invalid_token');
      if (!principal.scopes.includes(resource.requiredScope)) return oauth.challenge(resource, res, 'insufficient_scope');
      actor = sha256(principal.clientId).slice(0, 12);
      res.set({ 'Cache-Control': 'no-store', 'X-Accel-Buffering': 'no' });
      if (wechat && !state.allowRequest('mcp:' + resource.name + ':' + actor, 120, 60_000, now())) {
        return res.set('Retry-After', '60').status(429).json({ error: 'client_rate_limit' });
      }
      const methods = wechat ? ['POST'] : ['GET', 'POST', 'DELETE'];
      if (!methods.includes(req.method)) return res.set('Allow', [...methods, 'OPTIONS'].join(', ')).sendStatus(405);
      res.locals.principal = principal;
      next();
    }, parse, async (req, res) => {
      if (wechat) await handleWechatMcp(req, res, () => wechat.createMcpServer(res.locals.principal));
      else await backends.get(resource.name)!.handle(req, res, res.locals.principal);
    });
  }

  const handleError: ErrorRequestHandler = (error, _req, res, _next) => {
    if (res.headersSent) { res.destroy(); return; }
    const status = [400, 413, 415].includes(error?.status) ? error.status : 500;
    res.status(status).json({ error: status === 500 ? 'server_error' : 'invalid_request' });
  };
  app.use(handleError);
  state.prune(now());
  const cleanup = setInterval(() => { try { state.prune(now()); } catch { console.error('state cleanup failed'); } }, 15 * 60_000);
  cleanup.unref();
  wechatAccounts?.start();
  notifications?.start();
  for (const route of wechatRoutes.values()) route.eventWebhooks?.start();
  return { app, state, resources, wechatAccounts, close: () => {
    clearInterval(cleanup);
    notifications?.close();
    for (const route of wechatRoutes.values()) route.eventWebhooks?.close();
    portal?.close();
    wechatLogin?.close();
    wechatAccounts?.close();
    state.close();
  } };
}

const entry = process.argv[1];
if (entry && existsSync(entry) && import.meta.url === pathToFileURL(realpathSync(entry)).href) {
  process.umask(0o077);
  try {
    const config = readConfig();
    const hub = createHub(config.hub, config.auth);
    const server = createServer({ requestTimeout: 60_000, headersTimeout: 10_000 }, hub.app);
    server.on('error', (error: NodeJS.ErrnoException) => {
      console.error('mcp-hub listen failed', error.code ?? 'unknown');
      hub.close();
      process.exitCode = 1;
    });
    server.listen(config.hub.port, '127.0.0.1', () => console.log('mcp-hub ready on loopback', config.hub.port));
    for (const signal of ['SIGTERM', 'SIGINT'] as const) {
      process.once(signal, () => {
        setTimeout(() => server.closeAllConnections(), 8000).unref();
        server.close(() => hub.close());
      });
    }
  } catch {
    console.error('mcp-hub 启动失败，请检查鉴权文件、配置结构和回环端口');
    process.exitCode = 1;
  }
}
