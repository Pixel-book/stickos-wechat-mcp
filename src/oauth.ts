import { createHmac } from 'node:crypto';
import { isIP } from 'node:net';
import { Router, json, urlencoded } from 'express';
import type { Request, Response } from 'express';
import { SignJWT, jwtVerify } from 'jose';
import type { AuthConfig, HubConfig } from './config.js';
import { matchesSecret, matchedTotpSteps, newToken, pkceChallenge, recoveryHash, sha256, verifyMasterPassword } from './credentials.js';
import { OAuthClients, checkClientSecret, clientAuthMethods, isLoopback, validateRedirect } from './oauth-clients.js';
import type { OAuthClient } from './oauth-clients.js';
import type { Authorization, Grant, Interaction, State } from './state.js';

const accessLifetime = 3600;
const refreshLifetime = 30 * 86_400_000;
const fifteenMinutes = 15 * 60_000;
export const oauthMetadataPath = '/.well-known/oauth-authorization-server';
export const resourceMetadataBase = '/.well-known/oauth-protected-resource';
const browserCookie = 'mcp_hub_consent';
const tokenIdPattern = /^[A-Za-z0-9_-]{43}$/;
const verifierPattern = /^[A-Za-z0-9._~-]{43,128}$/;

export interface Resource {
  name: string;
  label: string;
  path: string;
  url: string;
  requiredScope: string;
  scopes: string[];
  issuerPath?: string;
  wechat?: { sendScope?: string };
}

type Issuer = { path: string; url: string; resource?: Resource };

export interface Principal {
  grantId: string;
  clientId: string;
  scopes: readonly string[];
  expires: number;
}

type Form = Record<string, unknown>;
const field = (form: Form, name: string) => typeof form[name] === 'string' ? form[name] : undefined;
const parts = (scope: string) => scope.trim().split(/\s+/).filter(Boolean);
const oauthError = (res: Response, code: string, status = 400) => res.status(status).json({ error: code });
const authorizationKey = (value: string, issuer: Issuer) => sha256(issuer.path ? issuer.url + '\0' + value : value);
const escape = (text: string) => text.replace(/[&<>"']/g, (char) => {
  const entities: Record<string, string> = { '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' };
  return entities[char]!;
});

function duplicateFields(form: Form, fields: string[]) {
  return fields.some((name) => form[name] !== undefined && typeof form[name] !== 'string');
}

function consentHeaders(res: Response, callbackOrigin?: string) {
  // Chromium applies form-action to the 303 redirect too.
  const formTargets = callbackOrigin && /^https?:\/\/(?:[a-z0-9_.-]+|\[[0-9a-f:.]+\])(?::\d+)?$/i.test(callbackOrigin)
    ? "'self' " + callbackOrigin : "'self'";
  res.set({
    'Cache-Control': 'no-store',
    'Content-Security-Policy': `default-src 'none'; style-src 'unsafe-inline'; form-action ${formTargets}; frame-ancestors 'none'; base-uri 'none'`,
    // Browsers send a null Origin on form POSTs under no-referrer.
    'Referrer-Policy': 'same-origin',
    'X-Content-Type-Options': 'nosniff',
    'X-Frame-Options': 'DENY',
  });
}

function browserId(req: Request): string | undefined {
  const match = /(?:^|;\s*)mcp_hub_consent=([A-Za-z0-9_-]{43})(?:;|$)/.exec(req.headers.cookie ?? '');
  return match?.[1];
}

function consentPage(
  res: Response, id: string, request: Interaction, client: OAuthClient, resource: Resource,
  path: string, requireMaster: boolean, offerClientConfirmation: boolean, status = 200, message = '',
) {
  const { redirectUri, scope } = request;
  const callback = new URL(redirectUri);
  consentHeaders(res, callback.origin);
  const labels: Record<string, string> = { offline_access: '保持连接（刷新令牌）' };
  const sendScope = resource.wechat?.sendScope;
  if (resource.wechat) labels[resource.requiredScope] = '读取会话、消息和联系人';
  if (sendScope) labels[sendScope] = '发送微信消息';
  const permissions = parts(scope).map((item) => labels[item] ?? item);
  const loopback = isLoopback(callback.hostname) ? '<p>回调指向本机。请核对当前发起授权的应用。</p>' : '';
  const clientSite = client.id.startsWith('https:') ? '<dt>客户端登记网站</dt><dd>' + escape(new URL(client.id).hostname) + '</dd>' : '';
  const passwordInput = requireMaster ? '<label for="master">主口令</label><input id="master" name="master" type="password" autocomplete="current-password" maxlength="100">' : '';
  const sendPermission = sendScope && parts(scope).includes(sendScope)
    ? '<label class="check"><input type="checkbox" name="allow_send" value="yes">允许此客户端按会话白名单的权限发送微信消息</label>' : '';
  const clientConfirmation = offerClientConfirmation
    ? '<label class="check"><input type="checkbox" name="allow_client_confirmation" value="yes">信任此客户端接收我的「确认发送」并批准当前一条普通文字消息</label>'
      + '<p>请只勾选你信任的客户端。StickOS 会依照它提交的本人确认发送，即使收件人尚未设置发送权限。明确禁止发送的会话仍会拦截。</p>' : '';
  const feedback = message ? '<p class="feedback" role="alert">' + escape(message) + '</p>' : '';
  res.status(status).type('html').send([
    '<!doctype html><html lang="zh-CN"><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">',
    '<title>MCP 授权确认</title><style>body{margin:0;background:#eff3f1;color:#172822;font:16px/1.55 system-ui,sans-serif}',
    'main{max-width:520px;margin:7vh auto;padding:clamp(1.2rem,5vw,2.25rem);background:#fff;border:1px solid #d7e0dc;border-radius:14px}',
    'h1{font-size:1.6rem;margin:0 0 1rem}dl{margin:0 0 1rem}dt{font-weight:650;margin-top:.55rem}dd{margin:0;overflow-wrap:anywhere}',
    'input,select,button{font:inherit;padding:.55rem .7rem;border-radius:7px;border:1px solid #879b92}label{display:block;margin-top:.65rem}',
    'input:not([type=checkbox]),select{display:block;box-sizing:border-box;width:100%}button{margin:.9rem .5rem 0 0;cursor:pointer;background:#fff;color:#172822}',
    'button.primary{background:#17664c;border-color:#17664c;color:#fff}.feedback{color:#a32c26}.check{margin-top:.85rem}',
    '@media(max-width:600px){main{margin:1rem}}</style><main><h1>确认 MCP 授权</h1><dl>',
    '<dt>客户端</dt><dd>', escape(client.metadata.client_name ?? '未命名客户端'), '</dd>', clientSite,
    '<dt>服务</dt><dd>', escape(resource.label), '</dd>',
    '<dt>回调地址</dt><dd>', escape(redirectUri), '</dd><dt>请求权限</dt><dd>', escape(permissions.join('、')), '</dd></dl>',
    loopback, feedback, '<form action="', escape(path), '" method="post">',
    '<input type="hidden" name="interaction" value="', id, '">',
    '<label for="factor">验证方式</label><select id="factor" name="factor"><option value="totp">6 位动态验证码</option>',
    '<option value="recovery">一次性恢复码</option></select>',
    '<label for="credential">验证码或恢复码</label><input id="credential" name="credential" type="password" autocomplete="one-time-code" maxlength="45" autofocus>',
    passwordInput, sendPermission, clientConfirmation,
    '<button class="primary" name="action" value="approve">确认授权</button>',
    '<button name="action" value="deny" formnovalidate>拒绝</button></form></main></html>',
  ].join(''));
}

function callback(authorization: Authorization, origin: string, result: Record<string, string>, res: Response) {
  const url = new URL(authorization.redirectUri);
  for (const [name, value] of Object.entries(result)) url.searchParams.set(name, value);
  if (authorization.state !== undefined) url.searchParams.set('state', authorization.state);
  url.searchParams.set('iss', origin);
  consentHeaders(res, url.origin);
  res.set('Referrer-Policy', 'no-referrer');
  res.redirect(303, url.href);
}

function readClientAuth(req: Request): { id: string; method: string; secret?: string } | undefined {
  const form = req.body ?? {};
  const formId = field(form, 'client_id');
  const formSecret = field(form, 'client_secret');
  if (req.headers.authorization !== undefined) {
    const basic = /^Basic ([A-Za-z0-9+/=]{10,4096})$/i.exec(req.headers.authorization);
    if (!basic || formSecret !== undefined || form.client_assertion !== undefined) return;
    const decoded = Buffer.from(basic[1]!, 'base64').toString('utf8');
    const colon = decoded.indexOf(':');
    if (colon < 1) return;
    try {
      const parse = (part: string) => decodeURIComponent(part.replaceAll('+', ' '));
      const id = parse(decoded.slice(0, colon));
      if (formId !== undefined && formId !== id) return;
      return { id, method: 'client_secret_basic', secret: parse(decoded.slice(colon + 1)) };
    } catch {
      return;
    }
  }
  if (!formId || form.client_assertion !== undefined) return;
  return { id: formId, method: formSecret === undefined ? 'none' : 'client_secret_post', secret: formSecret };
}

export class OAuth {
  private readonly key: Uint8Array;
  private readonly clients: OAuthClients;
  private readonly byUrl: Map<string, Resource>;
  private readonly rootIssuer: Issuer;
  private readonly resourceIssuers = new Map<string, Issuer>();
  readonly router = Router({ caseSensitive: true, strict: true });

  constructor(private readonly hub: HubConfig, private readonly auth: AuthConfig, private readonly state: State,
    readonly resources: readonly Resource[], private readonly now: () => number) {
    this.key = Buffer.from(auth.tokenSecret, 'base64url');
    this.clients = new OAuthClients(state, now);
    this.byUrl = new Map(resources.map((item) => [item.url, item]));
    this.rootIssuer = { path: '', url: hub.publicOrigin };
    this.issuerRoutes(this.rootIssuer);
    for (const resource of resources) {
      if (!resource.issuerPath) continue;
      const issuer = { path: resource.issuerPath, url: hub.publicOrigin + resource.issuerPath, resource };
      this.resourceIssuers.set(resource.url, issuer);
      this.issuerRoutes(issuer);
    }
    this.router.get(resourceMetadataBase, (_req, res) => res.json(this.resourceMetadata()));
    for (const resource of resources) {
      this.router.get(resourceMetadataBase + resource.path, (_req, res) => res.json(this.resourceMetadata(resource)));
    }
  }

  resourceMetadata(resource?: Resource) {
    const issuer = resource && this.resources.length > 1 ? this.resourceIssuers.get(resource.url) : undefined;
    return {
      resource: resource?.url ?? this.hub.publicOrigin + '/',
      authorization_servers: [issuer?.url ?? this.rootIssuer.url],
      bearer_methods_supported: ['header'],
      scopes_supported: resource?.scopes ?? [...new Set(this.resources.flatMap((item) => item.scopes))],
      ...(resource ? { resource_name: resource.label } : {}),
    };
  }

  challenge(resource: Resource, res: Response, error?: 'invalid_token' | 'insufficient_scope') {
    const scope = resource.scopes.join(' ');
    const header = 'Bearer resource_metadata="' + this.hub.publicOrigin + resourceMetadataBase + resource.path
      + '", scope="' + scope + '"' + (error ? ', error="' + error + '"' : '');
    res.set('WWW-Authenticate', header).set('Cache-Control', 'no-store');
    return res.status(error === 'insufficient_scope' ? 403 : 401).json({ error: error ?? 'unauthorized' });
  }

  network(req: Request) {
    const peer = req.socket.remoteAddress ?? '';
    const incoming = this.hub.proxy === 'cloudflare' ? req.headers['cf-connecting-ip']
      : this.hub.proxy === 'nginx' ? req.headers['x-real-ip'] : undefined;
    const ip = peer === '127.0.0.1' && typeof incoming === 'string' && isIP(incoming) ? incoming : peer;
    return createHmac('sha256', this.key).update('auth-ip\0' + ip).digest('hex');
  }

  private issuerRoutes(issuer: Issuer) {
    const endpoints = issuer.path || '/oauth';
    const endpointUrl = this.hub.publicOrigin + endpoints;
    const authorizePath = endpoints + '/authorize';
    // Gemini also reads the discovery document with the well-known suffix after the issuer path.
    const metadataPaths = issuer.path ? [oauthMetadataPath + issuer.path, issuer.path + oauthMetadataPath] : oauthMetadataPath;
    this.router.get(metadataPaths, (_req, res) => {
      res.json({
        issuer: issuer.url,
        authorization_endpoint: endpointUrl + '/authorize',
        token_endpoint: endpointUrl + '/token',
        registration_endpoint: endpointUrl + '/register',
        revocation_endpoint: endpointUrl + '/revoke',
        response_types_supported: ['code'],
        response_modes_supported: ['query'],
        grant_types_supported: ['authorization_code', 'refresh_token'],
        token_endpoint_auth_methods_supported: clientAuthMethods,
        revocation_endpoint_auth_methods_supported: clientAuthMethods,
        code_challenge_methods_supported: ['S256'],
        authorization_response_iss_parameter_supported: true,
        client_id_metadata_document_supported: true,
        scopes_supported: issuer.resource?.scopes ?? [...new Set(this.resources.flatMap((item) => item.scopes))],
      });
    });

    this.router.post(endpoints + '/register', json({ limit: '32kb' }), (req, res) => {
      res.set('Cache-Control', 'no-store');
      const now = this.now();
      if (!this.state.allowRequest('register:' + this.network(req), 20, fifteenMinutes, now)
        || !this.state.allowRequest('registration', 240, fifteenMinutes, now)) return oauthError(res, 'temporarily_unavailable', 429);
      const client = this.clients.register(req.body);
      return client ? res.status(201).json(client) : oauthError(res, 'invalid_client_metadata');
    });

    const form = urlencoded({ extended: false, limit: '12kb', parameterLimit: 20 });
    this.router.get(authorizePath, (req, res) => this.startAuthorization(req, res, issuer));
    this.router.post(authorizePath, form, (req, res) => this.confirmAuthorization(req, res, issuer));
    this.router.post(endpoints + '/token', form, (req, res) => this.token(req, res, issuer));
    this.router.post(endpoints + '/revoke', form, (req, res) => this.revoke(req, res, issuer));
  }

  private requestedResource(url: string | undefined, requestedScopes: string[], issuer: Issuer): Resource | undefined {
    if (issuer.resource) return url === undefined || url === issuer.resource.url ? issuer.resource : undefined;
    if (url !== undefined) return this.byUrl.get(url);
    // Older clients can omit resource when their requested scopes select a single MCP.
    const matching = this.resources.filter((resource) => requestedScopes.every((scope) => resource.scopes.includes(scope)));
    return matching.length === 1 ? matching[0] : undefined;
  }

  private offersClientConfirmation(resource: Resource, scope: string): boolean {
    const sendScope = resource.wechat?.sendScope;
    return Boolean(this.hub.wechat?.management && resource.path === '/wechat/mcp' && sendScope && parts(scope).includes(sendScope));
  }

  private async startAuthorization(req: Request, res: Response, issuer: Issuer) {
    consentHeaders(res);
    const query = req.query;
    if (duplicateFields(query, ['client_id', 'redirect_uri', 'response_type', 'response_mode', 'code_challenge_method', 'code_challenge', 'resource', 'scope', 'state'])) {
      return oauthError(res, 'invalid_request');
    }
    const id = field(query, 'client_id');
    const redirectUri = field(query, 'redirect_uri');
    const challenge = field(query, 'code_challenge');
    const state = field(query, 'state');
    if (!id || !redirectUri || !challenge || !tokenIdPattern.test(challenge)
      || field(query, 'code_challenge_method') !== 'S256' || field(query, 'response_type') !== 'code'
      || (query.response_mode !== undefined && query.response_mode !== 'query') || (state?.length ?? 0) > 2048) {
      return oauthError(res, 'invalid_request');
    }
    if (!this.state.allowRequest('authorize:' + this.network(req), 45, fifteenMinutes, this.now())) {
      return oauthError(res, 'temporarily_unavailable', 429);
    }
    const client = await this.clients.get(id);
    if (!client || !validateRedirect(client, redirectUri)) return oauthError(res, 'invalid_client_or_redirect_uri');
    const requested = [...new Set(parts(field(query, 'scope') ?? ''))];
    const resource = this.requestedResource(field(query, 'resource'), requested, issuer);
    if (!resource) return oauthError(res, 'invalid_target');
    const scopes = requested.length ? requested : [resource.requiredScope];
    if (!scopes.includes(resource.requiredScope) || scopes.some((scope) => !resource.scopes.includes(scope))) {
      return oauthError(res, 'invalid_scope');
    }
    const interactionId = newToken();
    const browser = browserId(req) ?? newToken();
    const interaction = {
      clientId: id, redirectUri, challenge, state, resource: resource.url, scope: scopes.join(' '),
      browserHash: sha256(browser), expires: this.now() + 10 * 60_000,
    };
    res.cookie(browserCookie, browser, { httpOnly: true, sameSite: 'lax', secure: this.hub.publicOrigin.startsWith('https:'),
      maxAge: 10 * 60_000, path: req.path });
    this.state.storeInteraction(authorizationKey(interactionId, issuer), interaction);
    return consentPage(res, interactionId, interaction, client, resource, req.path, this.auth.requireMasterPassword,
      this.offersClientConfirmation(resource, interaction.scope));
  }

  private async confirmAuthorization(req: Request, res: Response, issuer: Issuer) {
    consentHeaders(res);
    if (req.headers.origin && req.headers.origin !== this.hub.publicOrigin) return oauthError(res, 'invalid_origin', 403);
    const form = req.body ?? {};
    const id = field(form, 'interaction');
    const browser = browserId(req);
    const action = field(form, 'action');
    if (!id || !tokenIdPattern.test(id) || !browser || !['approve', 'deny'].includes(action ?? '')
      || duplicateFields(form, ['interaction', 'action', 'factor', 'credential', 'master', 'allow_send', 'allow_client_confirmation'])) {
      return oauthError(res, 'invalid_request');
    }
    const interactionId = authorizationKey(id, issuer);
    const interaction = this.state.getInteraction(interactionId, this.now());
    if (!interaction || !matchesSecret(sha256(browser), interaction.browserHash)) return oauthError(res, 'invalid_request', 403);
    const client = await this.clients.get(interaction.clientId);
    const resource = this.byUrl.get(interaction.resource);
    if (!client || !resource || !validateRedirect(client, interaction.redirectUri)) return oauthError(res, 'invalid_request');
    const offerClientConfirmation = this.offersClientConfirmation(resource, interaction.scope);
    if (action === 'deny') {
      if (!this.state.transaction(() => {
        if (!this.state.getInteraction(interactionId, this.now())) return false;
        this.state.removeInteraction(interactionId);
        return true;
      })) return oauthError(res, 'invalid_request');
      return callback(interaction, issuer.url, { error: 'access_denied' }, res);
    }
    const network = this.network(req);
    const lockedUntil = this.state.lockedUntil(network);
    const retry = (until: number) => {
      const remaining = Math.max(1, Math.ceil((until - this.now()) / 1000));
      res.set('Retry-After', String(remaining));
      return consentPage(res, id, interaction, client, resource, req.path, this.auth.requireMasterPassword,
        offerClientConfirmation, 429, '失败次数过多，请稍后再试。');
    };
    if (lockedUntil > this.now()) return retry(lockedUntil);

    const factor = field(form, 'factor');
    const code = field(form, 'credential')?.trim() ?? '';
    const master = field(form, 'master') ?? '';
    const result = this.state.transaction(() => {
      const now = this.now();
      if (!this.state.getInteraction(interactionId, now)) return { expired: true };
      const locked = this.state.lockedUntil(network);
      if (locked > now) return { locked };
      const masterOk = !this.auth.requireMasterPassword || verifyMasterPassword(master, this.auth.masterPasswordHash);
      const valid = masterOk && (factor === 'recovery' ? this.useRecovery(code)
        : factor === 'totp' && this.state.consumeTotp(matchedTotpSteps(this.auth.totpSecret, code, now)));
      if (!valid) return { locked: this.state.recordFailure(network, now) };

      this.state.clearFailures(network);
      this.state.removeInteraction(interactionId);
      this.state.approveClient(client.id);
      const authorizationCode = newToken();
      const { browserHash: _browserHash, expires: _expires, ...authorization } = interaction;
      const sendScope = resource.wechat?.sendScope;
      authorization.scope = parts(authorization.scope).filter((scope) => resource.scopes.includes(scope)
        && (scope !== sendScope || field(form, 'allow_send') === 'yes')).join(' ');
      if (offerClientConfirmation && field(form, 'allow_send') === 'yes' && field(form, 'allow_client_confirmation') === 'yes') {
        authorization.clientSendConfirmation = true;
      }
      this.state.storeCode(authorizationKey(authorizationCode, issuer), authorization, now + 120_000);
      return { authorizationCode };
    });
    if (result.expired) return oauthError(res, 'invalid_request');
    if (result.locked) return retry(result.locked);
    if (!result.authorizationCode) {
      return consentPage(res, id, interaction, client, resource, req.path, this.auth.requireMasterPassword,
        offerClientConfirmation, 401, '验证码错误、已失效或已使用。');
    }
    return callback(interaction, issuer.url, { code: result.authorizationCode }, res);
  }

  private useRecovery(code: string) {
    const hash = recoveryHash(code);
    return !!hash && this.auth.recoveryCodeHashes.some((stored) => matchesSecret(hash, stored)) && this.state.consumeRecovery(hash);
  }

  private async authenticateClient(req: Request): Promise<OAuthClient | undefined> {
    const form = req.body ?? {};
    if (duplicateFields(form, ['client_id', 'client_secret'])) return;
    const credentials = readClientAuth(req);
    const client = credentials && await this.clients.get(credentials.id);
    if (client && checkClientSecret(client, credentials!.method, credentials!.secret)) return client;
  }

  private async token(req: Request, res: Response, issuer: Issuer) {
    res.set({ 'Cache-Control': 'no-store', Pragma: 'no-cache' });
    const form = req.body ?? {};
    if (duplicateFields(form, ['grant_type', 'code', 'redirect_uri', 'code_verifier', 'resource', 'refresh_token', 'scope'])) {
      return oauthError(res, 'invalid_request');
    }
    if (!this.state.allowRequest('token:' + this.network(req), 120, fifteenMinutes, this.now())) {
      return oauthError(res, 'temporarily_unavailable', 429);
    }
    const type = field(form, 'grant_type');
    const refreshAudit = { outcome: 'invalid_client', client: undefined as string | undefined, resource: undefined as string | undefined };
    if (type === 'refresh_token') res.once('finish', () => {
      console.log(JSON.stringify({ event: 'oauth_refresh', status: res.statusCode, ...refreshAudit }));
    });
    const client = await this.authenticateClient(req);
    if (!client) {
      if (req.headers.authorization) res.set('WWW-Authenticate', 'Basic realm="mcp-hub"');
      return oauthError(res, 'invalid_client', 401);
    }
    if (type === 'refresh_token') {
      refreshAudit.client = sha256(client.id).slice(0, 12);
      refreshAudit.outcome = 'unsupported_grant';
    }
    const resource = field(form, 'resource');
    if (resource !== undefined && (!this.byUrl.has(resource) || issuer.resource && resource !== issuer.resource.url)) {
      refreshAudit.outcome = 'invalid_target';
      return oauthError(res, 'invalid_target');
    }
    if (type === 'authorization_code' && client.metadata.grant_types.includes(type)) {
      const code = field(form, 'code');
      const verifier = field(form, 'code_verifier');
      if (!code || !tokenIdPattern.test(code) || !verifier || !verifierPattern.test(verifier)) return oauthError(res, 'invalid_grant');
      const codeHash = authorizationKey(code, issuer);
      const rotationId = client.metadata.grant_types.includes('refresh_token') ? newToken() : undefined;
      const grant = this.state.transaction(() => {
        const now = this.now();
        const access = this.state.getCode(codeHash, now);
        const allowed = access && this.byUrl.get(access.resource);
        if (!access || !allowed || access.clientId !== client.id || (resource && access.resource !== resource)
          || access.redirectUri !== field(form, 'redirect_uri')
          || !matchesSecret(pkceChallenge(verifier), access.challenge)) return;
        const scope = parts(access.scope).filter((item) => allowed.scopes.includes(item)).join(' ');
        const grant = { id: newToken(), clientId: client.id, resource: access.resource, scope,
          expires: now + (rotationId ? refreshLifetime : accessLifetime * 1000), revoked: null };
        this.state.removeCode(codeHash);
        this.state.storeGrant(grant, access.clientSendConfirmation === true && this.offersClientConfirmation(allowed, scope));
        if (rotationId) this.state.storeRefresh(rotationId, grant.id);
        return grant;
      });
      return grant ? res.json(await this.issue(grant, rotationId, issuer)) : oauthError(res, 'invalid_grant');
    }
    if (type === 'refresh_token' && client.metadata.grant_types.includes(type)) {
      refreshAudit.outcome = 'invalid_token';
      const oldToken = field(form, 'refresh_token');
      const present = oldToken && await this.verifyJwt(oldToken, 'refresh+jwt', resource ?? issuer.resource?.url, issuer.url);
      if (!present || present.clientId !== client.id) return oauthError(res, 'invalid_grant');
      refreshAudit.resource = this.byUrl.get(present.resource)?.name;
      refreshAudit.outcome = 'inactive_grant';
      const newId = newToken();
      const requested = field(form, 'scope');
      const grant = this.state.transaction(() => {
        const now = this.now();
        const original = this.state.getGrant(present.id);
        const oldRefresh = this.state.getRefresh(present.jti);
        if (!original || original.revoked !== null || original.expires <= now || original.resource !== present.resource
          || original.clientId !== present.clientId || !oldRefresh || oldRefresh.grantId !== original.id) return;
        if (oldRefresh.usedAt !== null) {
          refreshAudit.outcome = 'refresh_replay';
          this.state.revokeGrant(original.id, now);
          return;
        }
        const allowed = this.byUrl.get(original.resource);
        if (!allowed) return;
        const scope = requested === undefined ? present.scopes.filter((item) => allowed.scopes.includes(item))
          : [...new Set(parts(requested))];
        if (!scope.includes(allowed.requiredScope) || scope.some((item) => !allowed.scopes.includes(item)
          || !present.scopes.includes(item) || !parts(original.scope).includes(item))) {
          refreshAudit.outcome = 'invalid_scope';
          return;
        }
        this.state.useRefresh(present.jti, now);
        this.state.storeRefresh(newId, original.id);
        return { ...original, scope: scope.join(' ') };
      });
      if (!grant) return oauthError(res, 'invalid_grant');
      const tokens = await this.issue(grant, newId, issuer);
      refreshAudit.outcome = 'rotated';
      return res.json(tokens);
    }
    return oauthError(res, 'unsupported_grant_type');
  }

  private async issue(grant: Grant, refreshId: string | undefined, issuer: Issuer) {
    const now = Math.floor(this.now() / 1000);
    const expires = Math.floor(grant.expires / 1000);
    const accessExpires = Math.min(now + accessLifetime, expires);
    const sign = (type: string, id: string, exp: number) => new SignJWT({ client_id: grant.clientId, sid: grant.id, scope: grant.scope })
      .setProtectedHeader({ alg: 'HS256', typ: type }).setIssuer(issuer.url).setSubject('owner')
      .setAudience(grant.resource).setJti(id).setIssuedAt(now).setExpirationTime(exp).sign(this.key);
    const [accessToken, refreshToken] = await Promise.all([
      sign('at+jwt', newToken(), accessExpires),
      refreshId ? sign('refresh+jwt', refreshId, expires) : undefined,
    ]);
    return { token_type: 'Bearer', expires_in: accessExpires - now, scope: grant.scope,
      access_token: accessToken, ...(refreshToken ? { refresh_token: refreshToken } : {}) };
  }

  private async verifyJwt(token: string, type: string, audience?: string, issuer: string | string[] = this.rootIssuer.url) {
    if (token.length > 8192) return;
    try {
      const { payload } = await jwtVerify(token, this.key, {
        algorithms: ['HS256'], typ: type, issuer, subject: 'owner',
        audience, currentDate: new Date(this.now()), requiredClaims: ['iat', 'exp', 'aud', 'jti', 'sid', 'scope', 'client_id'],
      });
      if (typeof payload.aud !== 'string' || !this.byUrl.has(payload.aud) || typeof payload.sid !== 'string'
        || typeof payload.client_id !== 'string' || typeof payload.scope !== 'string'
        || !payload.jti || typeof payload.exp !== 'number' || (audience && audience !== payload.aud)) return;
      return { id: payload.sid, clientId: payload.client_id, resource: payload.aud,
        scopes: parts(payload.scope), jti: payload.jti, expires: payload.exp * 1000 };
    } catch {
      return;
    }
  }

  async access(token: string, resource: Resource): Promise<Principal | undefined> {
    const scopedIssuer = this.resourceIssuers.get(resource.url);
    const issuer = scopedIssuer ? [this.rootIssuer.url, scopedIssuer.url] : this.rootIssuer.url;
    const present = await this.verifyJwt(token, 'at+jwt', resource.url, issuer);
    const grant = present && this.state.getGrant(present.id);
    if (!present || !grant || grant.revoked !== null || grant.expires <= this.now() || grant.clientId !== present.clientId
      || grant.resource !== resource.url || present.scopes.some((scope) => !parts(grant.scope).includes(scope))) return;
    return { grantId: grant.id, clientId: grant.clientId, scopes: present.scopes.filter((scope) => resource.scopes.includes(scope)),
      expires: present.expires };
  }

  private async revoke(req: Request, res: Response, issuer: Issuer) {
    res.set('Cache-Control', 'no-store');
    const client = await this.authenticateClient(req);
    if (!client) return oauthError(res, 'invalid_client', 401);
    const token = field(req.body ?? {}, 'token');
    if (!token) return oauthError(res, 'invalid_request');
    const audience = issuer.resource?.url;
    const present = await this.verifyJwt(token, 'refresh+jwt', audience, issuer.url)
      ?? await this.verifyJwt(token, 'at+jwt', audience, issuer.url);
    if (present?.clientId === client.id) this.state.revokeGrant(present.id, this.now());
    return res.sendStatus(200);
  }
}
