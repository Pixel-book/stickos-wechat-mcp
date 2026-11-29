import assert from 'node:assert/strict';
import { once } from 'node:events';
import { readFile } from 'node:fs/promises';
import { createServer } from 'node:http';
import { dirname, isAbsolute, join } from 'node:path';
import { setTimeout as delay } from 'node:timers/promises';
import { pathToFileURL } from 'node:url';

const name = 'stickos-wechat';
const scopes = ['offline_access', 'wechat:read'];
const callbackPath = '/oauth/callback';
const callbackWindowSeconds = 12 * 60;
const flags = process.argv.slice(2);
const noOpen = flags.includes('--no-open');
const waitFlag = flags.find(flag => flag.startsWith('--wait-minutes='));
const waitMinutes = waitFlag ? Number(waitFlag.slice('--wait-minutes='.length)) : 15;
const paths = flags.filter(flag => flag !== '--no-open' && flag !== waitFlag);
const installed = process.platform === 'win32' && process.env.LOCALAPPDATA
  ? join(process.env.LOCALAPPDATA, 'Programs/StickOS-GeminiCLI/node_modules/@google/gemini-cli/bundle/chunk-4UW3VJTT.js') : undefined;
const bundle = paths[0] ?? installed;

async function verifyTools(cli, resource) {
  const workspace = { getDirectories: () => [], onDirectoriesChanged: () => () => {} };
  const context = { sanitizationConfig: { enableEnvironmentVariableRedaction: true, allowedEnvironmentVariables: [], blockedEnvironmentVariables: [] },
    emitMcpDiagnostic(level) { if (level === 'error') throw new Error('Gemini CLI MCP diagnostics reported an error'); } };
  const client = new cli.McpClient(name, { url: resource, type: 'http', timeout: 12_000, trust: false,
    oauth: { enabled: true }, includeTools: ['wechat_get_connection_status'] }, workspace, context, false, '0.71.1');
  try {
    await client.connect();
    const tools = await client.discoverTools(context);
    const tool = tools.find(item => item.serverToolName === 'wechat_get_connection_status' && item.isReadOnly);
    assert.ok(tool);
    const result = await tool.build({}).execute({ abortSignal: AbortSignal.timeout(12_000) });
    assert.ok(!result.error && Array.isArray(result.llmContent));
    const status = result.llmContent.map(part => {
      if (typeof part.text !== 'string') return;
      const wrapped = /^<untrusted_context(?: source="[\w-]+")?>\n([\s\S]+)\n<\/untrusted_context>$/.exec(part.text);
      try { return JSON.parse(wrapped?.[1] ?? part.text); } catch { return; }
    }).find(item => typeof item?.state === 'string' && typeof item.identityVerified === 'boolean');
    assert.ok(status, 'The expected StickOS connection status was not returned');
    console.log(JSON.stringify({ status: 'connected', tool: tool.serverToolName,
      wechatOnline: status.state === 'online', identityVerified: status.identityVerified }));
  } finally { await client.disconnect(); }
}

let phase = 'configuration';
let callbackServer;
let deadline;
let receivedLanding;
try {
  assert.ok(bundle && isAbsolute(bundle) && paths.length <= 1 && Number.isInteger(waitMinutes) && waitMinutes >= 11 && waitMinutes <= 60);
  const cli = await import(pathToFileURL(bundle).href);
  const storage = new cli.MCPOAuthTokenStorage();
  const settings = JSON.parse(await readFile(join(dirname(storage.getTokenFilePath()), 'settings.json'), 'utf8'));
  const entry = settings.mcpServers?.[name];
  const configured = entry?.httpUrl ?? entry?.url;
  assert.equal(typeof configured, 'string');
  const endpoint = new URL(configured);
  assert.ok(endpoint.protocol === 'https:' && !endpoint.username && !endpoint.password
    && !endpoint.search && !endpoint.hash
    && /^\/wechat(?:\/accounts\/[A-Za-z0-9_-]{1,128})?\/mcp$/.test(endpoint.pathname));
  const resource = endpoint.href;
  const origin = endpoint.origin;
  const existing = await storage.getCredentials(name);
  if (existing) {
    phase = 'verify_existing';
    assert.equal(existing.mcpServerUrl, resource);
  } else {
    phase = 'discovery';
    const provider = new cli.MCPOAuthProvider();
    const metadata = await provider.discoverOAuthFromMCPServer(resource);
    const issuer = metadata?.issuer;
    assert.ok(issuer === origin || endpoint.pathname === '/wechat/mcp' && issuer === origin + '/oauth/wechat');
    const endpoints = issuer === origin ? issuer + '/oauth' : issuer;
    assert.equal(metadata.authorizationUrl, endpoints + '/authorize');
    assert.equal(metadata.registrationUrl, endpoints + '/register');
    assert.equal(metadata.tokenUrl, endpoints + '/token');
    assert.equal(metadata?.authorizationResponseIssParameterSupported, true);

    const pkce = cli.generatePKCEParams();
    let resolveCode;
    let rejectCode;
    const received = new Promise((resolve, reject) => { resolveCode = resolve; rejectCode = reject; });
    received.catch(() => {});
    let localOrigin;
    let authorization;
    let authorizationOpened = false;
    let consumed = false;
    let showLanding;
    receivedLanding = new Promise(resolve => { showLanding = resolve; });
    const waitForOwner = (seconds, expiredPhase) => {
      clearTimeout(deadline);
      deadline = setTimeout(() => {
        phase = expiredPhase;
        rejectCode(new Error());
      }, seconds * 1000);
    };
    callbackServer = createServer({ requestTimeout: 5000, headersTimeout: 5000 }, (req, res) => {
      res.setHeader('Cache-Control', 'no-store');
      res.setHeader('Referrer-Policy', 'no-referrer');
      res.setHeader('Content-Type', 'text/plain; charset=utf-8');
      if (!localOrigin || req.method !== 'GET' || req.headers.host !== new URL(localOrigin).host || !req.url?.startsWith('/')) {
        return res.writeHead(404).end();
      }
      let url;
      try { url = new URL(req.url, localOrigin); } catch { return res.writeHead(400).end(); }
      if (url.origin !== localOrigin) return res.writeHead(404).end();
      if (consumed) {
        if (url.pathname !== '/result' || url.search) return res.writeHead(404).end();
        res.writeHead(200).end('已收到授权回调，Gemini CLI 正在核对连接。可以关闭此页面。');
        showLanding();
        return;
      }
      if (url.pathname === '/start' && !url.search && authorization) {
        if (!authorizationOpened) {
          authorizationOpened = true;
          waitForOwner(callbackWindowSeconds, 'authorization_window_expired');
        }
        return res.writeHead(303, { Location: authorization }).end();
      }
      if (url.pathname !== callbackPath) return res.writeHead(404).end();
      const states = url.searchParams.getAll('state');
      const issuers = url.searchParams.getAll('iss');
      if (states.length !== 1 || states[0] !== pkce.state || issuers.length !== 1 || issuers[0] !== issuer) {
        return res.writeHead(400).end('授权回调未通过校验。');
      }
      const codes = url.searchParams.getAll('code');
      const errors = url.searchParams.getAll('error');
      if (errors.length === 1 && !codes.length) {
        consumed = true;
        res.writeHead(400).end('本次授权已取消。');
        phase = 'authorization_declined';
        return rejectCode(new Error());
      }
      if (errors.length || codes.length !== 1 || !/^[A-Za-z0-9_-]{32,128}$/.test(codes[0])) return res.writeHead(400).end('授权码无效。');
      consumed = true;
      res.writeHead(303, { Location: '/result' }).end();
      resolveCode(codes[0]);
    });
    callbackServer.listen(0, '127.0.0.1');
    await once(callbackServer, 'listening');
    const { port, address } = callbackServer.address();
    assert.equal(address, '127.0.0.1');
    localOrigin = 'http://127.0.0.1:' + port;

    phase = 'registration';
    const redirectUri = localOrigin + callbackPath;
    const registered = await provider.registerClient(metadata.registrationUrl, { redirectUri, scopes }, port, resource);
    assert.ok(registered.client_id);
    const flow = { ...metadata, clientId: registered.client_id, redirectUri, scopes };
    const url = new URL(cli.buildAuthorizationUrl(flow, pkce, port, resource));
    assert.equal(url.origin + url.pathname, metadata.authorizationUrl);
    assert.equal(url.searchParams.get('redirect_uri'), redirectUri);
    assert.equal(url.searchParams.get('resource'), resource);
    assert.equal(url.searchParams.get('code_challenge_method'), 'S256');
    authorization = url.href;

    phase = 'awaiting_owner_totp';
    const setupUrl = localOrigin + '/start';
    const expiresInSeconds = waitMinutes * 60;
    console.log(JSON.stringify({ status: phase, setupUrl, resource, scopes, expiresInSeconds, callbackWindowSeconds }));
    waitForOwner(expiresInSeconds, 'setup_link_expired');
    if (!noOpen) void Promise.resolve().then(() => cli.openBrowserSecurely(setupUrl)).catch(() => {
      console.error(JSON.stringify({ status: 'browser_open_failed', setupUrl }));
    });
    const code = await received;
    clearTimeout(deadline);

    phase = 'token_exchange';
    const result = await cli.exchangeCodeForToken(flow, code, pkce.codeVerifier, port, resource);
    assert.ok(result.access_token && result.refresh_token && result.expires_in > 0 && result.token_type === 'Bearer');
    assert.deepEqual(result.scope?.trim().split(/\s+/).sort(), scopes);
    assert.equal(await storage.getCredentials(name), null);
    phase = 'token_storage';
    await storage.saveToken(name, { accessToken: result.access_token, refreshToken: result.refresh_token,
      scope: result.scope, tokenType: result.token_type, expiresAt: Date.now() + 1000 * result.expires_in },
    registered.client_id, metadata.tokenUrl, resource);
    phase = 'verify_new';
  }
  await verifyTools(cli, resource);
} catch (error) {
  console.error(JSON.stringify({ status: 'incomplete', phase, error: error?.name ?? 'Error' }));
  process.exitCode = 1;
} finally {
  clearTimeout(deadline);
  if (receivedLanding && !['awaiting_owner_totp', 'setup_link_expired', 'authorization_window_expired', 'authorization_declined'].includes(phase)) {
    await Promise.race([receivedLanding, delay(1000, undefined, { ref: false })]);
  }
  callbackServer?.close();
  callbackServer?.closeAllConnections();
}
