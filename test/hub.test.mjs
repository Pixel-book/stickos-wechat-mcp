import assert from 'node:assert/strict';
import { execFile } from 'node:child_process';
import { randomBytes, randomInt } from 'node:crypto';
import { once } from 'node:events';
import { mkdtemp, readFile, readdir, rm } from 'node:fs/promises';
import { createServer } from 'node:http';
import { tmpdir } from 'node:os';
import { dirname, join, resolve } from 'node:path';
import test from 'node:test';
import { fileURLToPath } from 'node:url';
import { promisify } from 'node:util';
import { Client } from '@modelcontextprotocol/sdk/client/index.js';
import { StreamableHTTPClientTransport } from '@modelcontextprotocol/sdk/client/streamableHttp.js';
import { decodeJwt } from 'jose';
import { credentialDirectory, hubSchema, readSecretFile, writeNewPrivateFile } from '../dist/config.js';
import {
  base32Encode, hashMasterPassword, matchedTotpSteps, newRecoveryCode, newToken,
  pkceChallenge, recoveryHash, sha256, totpAtStep,
} from '../dist/credentials.js';
import { createHub } from '../dist/main.js';
import { isPublicAddress } from '../dist/oauth-clients.js';
import { createLoginBroker, loginBrokerSchema } from '../dist/wechat-login.js';
import { matchesVaultIdentity, WxVault } from '../dist/wechat-vault.js';

test('systemd credential mode fails closed and allows explicitly separate isolated files', async (t) => {
  const root = await mkdtemp(join(tmpdir(), 'mcp-credential-test-'));
  const separate = join(root, 'fixture.token');
  writeNewPrivateFile(separate, 'fixture token stand-in');
  const priorMode = process.env.MCP_HUB_SYSTEMD_CREDENTIALS;
  const priorDirectory = process.env.CREDENTIALS_DIRECTORY;
  t.after(async () => {
    if (priorMode === undefined) delete process.env.MCP_HUB_SYSTEMD_CREDENTIALS;
    else process.env.MCP_HUB_SYSTEMD_CREDENTIALS = priorMode;
    if (priorDirectory === undefined) delete process.env.CREDENTIALS_DIRECTORY;
    else process.env.CREDENTIALS_DIRECTORY = priorDirectory;
    await rm(root, { recursive: true, force: true });
  });
  process.env.MCP_HUB_SYSTEMD_CREDENTIALS = '1';
  delete process.env.CREDENTIALS_DIRECTORY;
  const managed = join(credentialDirectory, 'auth.json');
  assert.throws(() => readSecretFile(managed), /systemd 凭据目录不可用/);
  process.env.CREDENTIALS_DIRECTORY = root;
  assert.throws(() => readSecretFile(managed), /systemd 凭据目录不可用/);
  assert.equal(readSecretFile(separate), 'fixture token stand-in');
});

test('the encrypted login operator requires a separate mounted state key and all tokens in its credential directory', (t) => {
  const priorMode = process.env.MCP_HUB_SYSTEMD_CREDENTIALS;
  const priorDirectory = process.env.CREDENTIALS_DIRECTORY;
  t.after(() => {
    if (priorMode === undefined) delete process.env.MCP_HUB_SYSTEMD_CREDENTIALS;
    else process.env.MCP_HUB_SYSTEMD_CREDENTIALS = priorMode;
    if (priorDirectory === undefined) delete process.env.CREDENTIALS_DIRECTORY;
    else process.env.CREDENTIALS_DIRECTORY = priorDirectory;
  });
  process.env.MCP_HUB_SYSTEMD_CREDENTIALS = '1';
  delete process.env.CREDENTIALS_DIRECTORY;
  const portalFile = join(credentialDirectory, 'portal-fixture.token');
  const stateKey = join(credentialDirectory, 'operator-state-fixture.key');
  const config = loginBrokerSchema.parse({ port: 36176, nativeEndpoint: 'http://127.0.0.1:6174/v1', accessTokenFile: portalFile,
    stateKeyFile: stateKey, accounts: [{ id: 'sample', readTokenFile: join(credentialDirectory, 'read-fixture.token'),
      loginTokenFile: join(credentialDirectory, 'login-fixture.token') }] });
  assert.equal(loginBrokerSchema.safeParse({ ...config, stateKeyFile: portalFile }).success, false);
  assert.throws(() => createLoginBroker({ ...config, stateKeyFile: undefined }), /加密凭据和独立状态密钥/);
  const outside = { ...config.accounts[0], loginTokenFile: join(tmpdir(), 'outside-operator-fixture.token') };
  assert.throws(() => createLoginBroker({ ...config, accounts: [outside] }), /加密凭据和独立状态密钥/);
  assert.throws(() => createLoginBroker(config), /systemd 凭据目录不可用/);

  const gateway = { publicOrigin: 'http://127.0.0.1:6175', wechat: { accountId: 'sample', tokenFile: portalFile,
    management: { dataDir: join(tmpdir(), 'uncreated-wechat-fixture'), keyFile: stateKey,
      loginBroker: { endpoint: 'http://127.0.0.1:6176', tokenFile: portalFile } } } };
  assert.equal(hubSchema.safeParse(gateway).success, false);
});

async function listen(server) {
  // Windows can assign a system-selected port that Fetch blocks.
  for (let attempt = 0; attempt < 12; attempt++) {
    const listening = once(server, 'listening');
    server.listen(randomInt(49_152, 65_536), '127.0.0.1');
    try {
      await listening;
      return 'http://127.0.0.1:' + server.address().port;
    } catch (error) {
      if (error.code !== 'EADDRINUSE' && error.code !== 'EACCES') throw error;
    }
  }
  assert.fail('No loopback port for the test service');
}

function json(res, status, body) {
  res.writeHead(status, { 'Content-Type': 'application/json' });
  res.end(JSON.stringify(body));
}

test('a release verifies the existing WeChat binding before creating temporary OAuth state', async (t) => {
  const directory = await mkdtemp(join(tmpdir(), 'stickos-release-gate-test-'));
  const token = newToken();
  const accountId = 'release-fixture';
  const account = { id: accountId, authenticated: false, connection: 'offline', ownUsername: 'synthetic-saved-device' };
  const calls = [];
  let status = 200;
  let response = account;
  const daemon = createServer((req, res) => {
    calls.push({ method: req.method, path: req.url });
    if (req.headers.authorization !== 'Bearer ' + token) return json(res, 401, {});
    return json(res, status, response);
  });
  t.after(async () => {
    await new Promise(resolve => daemon.close(resolve));
    await rm(directory, { recursive: true, force: true });
  });
  const endpoint = await listen(daemon);
  const tokenFile = join(directory, 'native.token');
  const auth = join(directory, 'auth.json');
  const hub = join(directory, 'hub.json');
  const dataDir = join(directory, 'vault');
  const keyFile = join(directory, 'vault.key');
  writeNewPrivateFile(tokenFile, token);
  writeNewPrivateFile(keyFile, newToken());
  writeNewPrivateFile(auth, JSON.stringify({
    version: 1, totpSecret: base32Encode(randomBytes(20)), tokenSecret: newToken(),
    masterPasswordHash: hashMasterPassword(newToken()), requireMasterPassword: false,
    recoveryCodeHashes: Array.from({ length: 8 }, () => recoveryHash(newRecoveryCode())),
  }));
  writeNewPrivateFile(hub, JSON.stringify({ publicOrigin: endpoint, statePath: join(directory, 'state.db'),
    wechat: { accountId, endpoint: endpoint + '/v1', tokenFile, management: { dataDir, keyFile } } }));
  const verifier = fileURLToPath(new URL('../ops/verify-wechat-origin.mjs', import.meta.url));
  const env = { ...process.env, MCP_AUTH_CONFIG: auth, MCP_HUB_CONFIG: hub, MCP_HUB_SYSTEMD_CREDENTIALS: '0' };
  const run = promisify(execFile);
  async function blocked(code) {
    await assert.rejects(run(process.execPath, [verifier, '--require-bound-account'], { env, timeout: 8000 }), error => {
      assert.equal(error.code, 1);
      assert.equal(error.stdout, '');
      assert.equal(error.stderr.trim(), 'WeChat release preflight blocked (' + code + ').');
      return true;
    });
  }
  const online = { ...account, authenticated: true, connection: 'online' };
  response = online;
  assert.equal(matchesVaultIdentity(dataDir, keyFile, accountId, account.ownUsername), undefined);
  await blocked('native_account_unverified');
  assert.deepEqual((await readdir(directory)).sort(), ['auth.json', 'hub.json', 'native.token', 'vault.key']);

  const vault = new WxVault(dataDir, keyFile, accountId, Date.now());
  try { assert.equal(vault.pinIdentity(account.ownUsername, ['filehelper'], Date.now()), true); }
  finally { vault.close(); }
  const database = join(dataDir, (await readdir(dataDir))[0], 'wechat.db');
  const previous = await readFile(database);
  assert.equal(matchesVaultIdentity(dataDir, keyFile, accountId, account.ownUsername), true);
  assert.equal(matchesVaultIdentity(dataDir, keyFile, accountId, 'synthetic-different-device'), false);
  const blockers = [
    ['login_required', 200, account],
    ['reconnecting', 200, { ...account, connection: 'reconnecting' }],
    ['native_account_unverified', 200, { ...online, id: 'different-slot' }],
    ['account_changed', 200, { ...online, ownUsername: 'synthetic-different-device' }],
    ['native_access_denied', 403, { error: { code: 'scope_required' } }],
  ];
  for (const [code, upstreamStatus, upstreamBody] of blockers) {
    status = upstreamStatus;
    response = upstreamBody;
    await blocked(code);
  }
  assert.deepEqual(calls, Array.from({ length: blockers.length + 1 }, () => ({ method: 'GET', path: '/v1/accounts/' + accountId })));
  assert.deepEqual(await readFile(database), previous);
  assert.deepEqual(await readdir(dirname(database)), ['wechat.db']);
  assert.deepEqual((await readdir(directory)).sort(), ['auth.json', 'hub.json', 'native.token', 'vault', 'vault.key']);
});

async function fixture(t, { diagnosticsMs, managed = false } = {}) {
  const temporaryBase = resolve(tmpdir());
  const directory = await mkdtemp(join(temporaryBase, 'mcp-hub-test-'));
  const daemonToken = newToken();
  const tokenFile = join(directory, 'wx.token');
  writeNewPrivateFile(tokenFile, daemonToken + '\n');
  const management = managed ? { keyFile: join(directory, 'vault.key'), dataDir: join(directory, 'vault') } : undefined;
  if (management) writeNewPrivateFile(management.keyFile, newToken());
  const calls = [];
  const receipts = new Map();
  const daemon = createServer(async (req, res) => {
    if (req.headers.authorization !== 'Bearer ' + daemonToken) return json(res, 401, {});
    const url = new URL(req.url, 'http://127.0.0.1');
    const path = url.pathname.replace('/v1/accounts/isolated-test', '');
    calls.push({ path, method: req.method, key: req.headers['idempotency-key'] });
    if (path === '/sends' && req.method === 'POST') {
      const chunks = [];
      for await (const chunk of req) chunks.push(chunk);
      const input = JSON.parse(Buffer.concat(chunks).toString('utf8'));
      const key = req.headers['idempotency-key'];
      if (typeof key !== 'string' || input.threadId !== 'filehelper') return json(res, 400, {});
      const receipt = { id: 'receipt-' + (receipts.size + 1), state: 'accepted' };
      if (!receipts.has(key)) receipts.set(key, receipt);
      return json(res, 202, receipts.get(key));
    }
    if (path === '/sends/by-idempotency-key') {
      const receipt = receipts.get(url.searchParams.get('key'));
      return json(res, receipt ? 200 : 404, receipt ?? {});
    }
    return json(res, 200, { items: [{ path }], nextCursor: null });
  });

  let upstreamAuth;
  const proxyOrigin = createServer((req, res) => {
    upstreamAuth = req.headers.authorization;
    res.writeHead(200, { 'Content-Type': 'text/event-stream' });
    res.write('event: message\ndata: {"result":"first message"}\n\n');
    const finish = setTimeout(() => res.end('event: message\ndata: {"result":"last message"}\n\n'), 1000);
    res.once('close', () => clearTimeout(finish));
  });

  const server = createServer();
  const [publicOrigin, wx, upstream] = await Promise.all([listen(server), listen(daemon), listen(proxyOrigin)]);
  let now = Date.now();
  const config = hubSchema.parse({
    publicOrigin, port: server.address().port, corsOrigins: ['https://client.example'],
    ...(diagnosticsMs === undefined ? {} : { clientDiagnosticsUntil: new Date(now + diagnosticsMs).toISOString() }),
    statePath: join(directory, 'state.db'),
    wechat: { accountId: 'isolated-test', tokenFile, endpoint: wx + '/v1', management },
    upstreams: [
      { name: 'yorozuya', label: '万事屋 v2', endpoint: upstream + '/mcp', scope: 'yorozuya:workbench', bearerTokenFile: tokenFile },
      { name: 'zuoyebang', label: '作业帮', endpoint: upstream + '/mcp', scope: 'zuoyebang:search', bearerTokenFile: tokenFile },
    ],
  });
  const next = (milliseconds) => { now += milliseconds; };
  const recovery = Array.from({ length: 8 }, newRecoveryCode);
  const secret = base32Encode(randomBytes(20));
  const auth = {
    version: 1, totpSecret: secret, tokenSecret: newToken(), masterPasswordHash: hashMasterPassword(newToken()),
    requireMasterPassword: false, recoveryCodeHashes: recovery.map(recoveryHash),
  };
  const hub = createHub(config, auth, () => now);
  server.on('request', hub.app);
  t.after(async () => {
    for (const item of [server, daemon, proxyOrigin]) {
      const closed = once(item, 'close');
      item.close();
      item.closeAllConnections();
      await closed;
    }
    hub.close();
    assert.equal(dirname(directory), temporaryBase);
    await rm(directory, { recursive: true });
  });
  const url = (path) => publicOrigin + path;
  const fetchPath = (path, options) => fetch(url(path), options);
  const totp = () => totpAtStep(secret, Math.floor(now / 30_000));
  const wrongTotp = () => ['000000', '111111', '222222', '333333'].find((code) => !matchedTotpSteps(secret, code, now).length);
  return { url, fetchPath, totp, wrongTotp, next, recovery, calls, receipts, daemonToken, state: hub.state, now: () => now,
    getUpstreamAuth: () => upstreamAuth };
}

const redirectUri = 'http://127.0.0.1:18290/callback';
const resourceInfo = {
  wechat: 'wechat:read wechat:send',
  yorozuya: 'yorozuya:workbench',
  zuoyebang: 'zuoyebang:search',
};
const form = { 'Content-Type': 'application/x-www-form-urlencoded' };

function register(f, overrides = {}, oauthBase = '/oauth') {
  return f.fetchPath(oauthBase + '/register', {
    method: 'POST', headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ client_name: '测试客户端 <测试>', redirect_uris: [redirectUri], ...overrides }),
  });
}

async function begin(f, options = {}) {
  const {
    service = 'wechat', oauthBase = '/oauth', client = await (await register(f, {}, oauthBase)).json(), verifier = newToken(),
    reply = redirectUri, method = 'S256', scope = resourceInfo[service],
  } = options;
  const resource = f.url('/' + service + '/mcp');
  const query = new URLSearchParams({ client_id: client.client_id, redirect_uri: reply,
    response_type: 'code', code_challenge_method: method, code_challenge: pkceChallenge(verifier),
    resource, scope, state: 'synthetic-state' });
  const response = await f.fetchPath(oauthBase + '/authorize?' + query);
  const html = await response.text();
  return {
    client, verifier, resource, reply, response, html, oauthBase,
    interaction: /name="interaction" value="([^"]+)"/.exec(html)?.[1],
    cookie: response.headers.get('set-cookie')?.split(';')[0],
  };
}

function authorize(f, flow, code = f.totp(), options = {}) {
  const { factor = 'totp', cookie = flow.cookie, allowSend = true, origin = f.url('') } = options;
  const fields = { interaction: flow.interaction, factor, credential: code, action: 'approve' };
  if (allowSend) fields.allow_send = 'yes';
  if (options.clientConfirmation) fields.allow_client_confirmation = 'yes';
  return f.fetchPath(flow.oauthBase + '/authorize', {
    method: 'POST', headers: { ...form, Origin: origin, ...(cookie ? { Cookie: cookie } : {}) }, redirect: 'manual',
    body: new URLSearchParams(fields),
  });
}

function redeem(f, flow, code, overrides = {}) {
  return f.fetchPath(flow.oauthBase + '/token', {
    method: 'POST', headers: form,
    body: new URLSearchParams({ grant_type: 'authorization_code', client_id: flow.client.client_id,
      code, code_verifier: flow.verifier, resource: flow.resource, redirect_uri: flow.reply, ...overrides }),
  });
}

async function issue(f, options = {}) {
  const flow = await begin(f, options);
  assert.equal(flow.response.status, 200);
  const approved = await authorize(f, flow, f.totp(), options);
  assert.equal(approved.status, 303);
  const callback = new URL(approved.headers.get('location'));
  assert.equal(callback.searchParams.get('iss'), f.url(''));
  assert.equal(callback.searchParams.get('state'), 'synthetic-state');
  const response = await redeem(f, flow, callback.searchParams.get('code'));
  assert.equal(response.status, 200);
  return { flow, tokens: await response.json() };
}

async function mcp(t, url, accessToken) {
  const transport = new StreamableHTTPClientTransport(new URL(url), {
    requestInit: { headers: { Authorization: 'Bearer ' + accessToken } },
  });
  const client = new Client({ name: 'mcp-hub-test', version: '1.0.0' });
  await client.connect(transport);
  t.after(() => client.close());
  return client;
}

test('RFC 6238 SHA-1 and ±1 window', () => {
  const secret = base32Encode(Buffer.from('12345678901234567890'));
  assert.equal(totpAtStep(secret, 1, 8), '94287082');
  assert.equal(totpAtStep(secret, Math.floor(1_111_111_109 / 30), 8), '07081804');
  assert.deepEqual(matchedTotpSteps(secret, totpAtStep(secret, 4), 150_000), [4]);
  assert.deepEqual(matchedTotpSteps(secret, totpAtStep(secret, 6), 150_000), [6]);
  assert.deepEqual(matchedTotpSteps(secret, totpAtStep(secret, 3), 150_000), []);
});

test('CIMD connection rules reject nonpublic addresses and mapped IPv4', () => {
  for (const address of ['127.0.0.1', '::1', '::ffff:127.0.0.1', '10.0.0.1', '100.64.0.1', '169.254.169.254', '192.0.2.1', '198.18.0.1', 'fc00::1', 'fe80::1']) {
    assert.equal(isPublicAddress(address), false, address);
  }
  assert.equal(isPublicAddress('1.1.1.1'), true);
  assert.equal(isPublicAddress('2606:4700:4700::1111'), true);
});

test('temporary client diagnostics trace OAuth and MCP negotiation and redact request data', async (t) => {
  const log = t.mock.method(console, 'info', () => {});
  const f = await fixture(t, { diagnosticsMs: 3000 });
  const entries = () => log.mock.calls.map(call => JSON.parse(call.arguments[0]));
  assert.equal((await f.fetchPath('/.well-known/oauth-protected-resource/wechat/mcp?x=private-query')).status, 200);
  assert.equal((await f.fetchPath('/.well-known/oauth-authorization-server')).status, 200);
  assert.equal((await f.fetchPath('/wechat/mcp', { method: 'POST', headers: { Authorization: 'Bearer private-bearer' } })).status, 401);

  const { flow, tokens } = await issue(f);
  const fingerprint = sha256(flow.client.client_id).slice(0, 12);
  const send = (method, protocol, params) => f.fetchPath('/wechat/mcp', {
    method: 'POST', headers: { Authorization: 'Bearer ' + tokens.access_token, 'Content-Type': 'application/json',
      Accept: 'application/json, text/event-stream', 'Mcp-Protocol-Version': protocol },
    body: JSON.stringify({ jsonrpc: '2.0', id: 1, method, params }),
  });
  const discovery = await send('server/discover', '2026-07-28', {});
  assert.equal(discovery.status, 400);
  await discovery.text();
  const initialize = await send('initialize', '2025-11-25', {
    protocolVersion: '2025-11-25', capabilities: {}, clientInfo: { name: 'private-client-name', version: '1' },
  });
  assert.equal(initialize.status, 200);
  await initialize.json();
  const malformed = await send('private-rpc-method', 'private-header-value', { text: 'private-chat-body' });
  assert.equal(malformed.status, 400);
  await malformed.text();

  const seen = entries();
  assert.deepEqual(seen.filter(entry => entry.stage !== 'mcp').map(entry => [entry.stage, entry.status, entry.resource]), [
    ['resource_metadata', 200, 'wechat'], ['issuer_metadata', 200, undefined], ['register', 201, undefined],
    ['authorize', 200, 'wechat'], ['authorize', 303, undefined], ['token', 200, 'wechat'],
  ]);
  assert.equal(seen.find(entry => entry.stage === 'token').grant, 'authorization_code');
  assert.deepEqual(seen.filter(entry => entry.stage === 'mcp').map(entry => [entry.rpc, entry.headerVersion, entry.status, entry.client]), [
    [undefined, undefined, 401, undefined], ['server/discover', '2026-07-28', 400, fingerprint],
    ['initialize', '2025-11-25', 200, fingerprint], ['other', 'other', 400, fingerprint],
  ]);
  assert.equal(seen.find(entry => entry.rpc === 'initialize').offeredVersion, '2025-11-25');
  const serialized = JSON.stringify(seen);
  for (const value of [tokens.access_token, tokens.refresh_token, f.totp(), flow.verifier, flow.client.client_id, redirectUri,
    'private-query', 'private-bearer', 'private-client-name', 'private-header-value', 'private-rpc-method', 'private-chat-body']) {
    assert.ok(!serialized.includes(value));
  }

  f.next(3000);
  assert.equal((await f.fetchPath('/.well-known/oauth-authorization-server')).status, 200);
  assert.deepEqual(entries(), seen);
});

test('scoped OAuth diagnostics classify the routed service and redact rejected targets', async (t) => {
  const log = t.mock.method(console, 'info', () => {});
  const f = await fixture(t, { diagnosticsMs: 3000 });
  const issuer = '/oauth/wechat';
  for (const path of ['/.well-known/oauth-authorization-server' + issuer, issuer + '/.well-known/oauth-authorization-server']) {
    assert.equal((await f.fetchPath(path)).status, 200);
  }
  await f.fetchPath(issuer + '/register', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: '{}' });
  await f.fetchPath(issuer + '/authorize?resource=private-rejected-resource');
  await f.fetchPath(issuer + '/token', { method: 'POST', body: new URLSearchParams({
    grant_type: 'refresh_token', refresh_token: 'private-refresh-value', resource: 'private-rejected-resource',
  }) });
  await f.fetchPath(issuer + '/revoke', { method: 'POST', body: new URLSearchParams({ token: 'private-revocation-value' }) });
  const entries = log.mock.calls.map(call => JSON.parse(call.arguments[0])).filter(entry => entry.event === 'client_diagnostic');
  assert.deepEqual(entries.map(entry => entry.stage), ['issuer_metadata', 'issuer_metadata', 'register', 'authorize', 'token', 'revoke']);
  assert.ok(entries.every(entry => entry.resource === 'wechat'));
  assert.equal(entries[3].target, 'other');
  assert.equal(entries[4].target, 'other');
  assert.equal(entries[4].grant, 'refresh_token');
  assert.doesNotMatch(JSON.stringify(entries), /private-/);
});

test('all resources challenge without a bearer and publish exact resource metadata', async (t) => {
  const f = await fixture(t);
  for (const service of Object.keys(resourceInfo)) {
    const path = '/' + service + '/mcp';
    const response = await f.fetchPath(path, { method: 'POST' });
    assert.equal(response.status, 401, service);
    const challenge = response.headers.get('www-authenticate');
    assert.match(challenge, /^Bearer resource_metadata="/);
    const document = await (await fetch(/resource_metadata="([^"]+)"/.exec(challenge)[1])).json();
    assert.equal(document.resource, f.url(path));
    assert.deepEqual(document.authorization_servers, [f.url(service === 'wechat' ? '/oauth/wechat' : '')]);
  }
  const as = await (await f.fetchPath('/.well-known/oauth-authorization-server')).json();
  assert.deepEqual(as.code_challenge_methods_supported, ['S256']);
  assert.equal(as.client_id_metadata_document_supported, true);
  const allowed = await f.fetchPath('/wechat/mcp', { method: 'OPTIONS', headers: { Origin: 'https://client.example' } });
  assert.equal(allowed.status, 204);
  assert.equal(allowed.headers.get('access-control-allow-origin'), 'https://client.example');
  assert.equal((await f.fetchPath('/wechat/mcp', { headers: { Origin: 'https://other.example' } })).status, 403);
});

test('DCR, verified redirect, cookie binding, PKCE and single-use code', async (t) => {
  const f = await fixture(t);
  assert.equal((await register(f, { redirect_uris: ['http://example.com/callback'] })).status, 400);
  assert.equal((await begin(f, { method: 'plain' })).response.status, 400);
  assert.equal((await begin(f, { reply: 'http://127.0.0.1:18290/other' })).response.status, 400);
  const flow = await begin(f, { reply: 'http://127.0.0.1:51930/callback' });
  assert.equal(flow.response.status, 200);
  assert.equal(flow.response.headers.get('referrer-policy'), 'same-origin');
  assert.match(flow.response.headers.get('content-security-policy'), /form-action 'self' http:\/\/127\.0\.0\.1:51930;/);
  assert.match(flow.html, /&lt;测试&gt;/);
  assert.equal((await authorize(f, flow, f.totp(), { origin: 'null' })).status, 403);
  assert.equal((await authorize(f, flow, f.totp(), { cookie: '' })).status, 400);
  const response = await authorize(f, flow);
  assert.equal(response.status, 303);
  assert.match(response.headers.get('content-security-policy'), /form-action 'self' http:\/\/127\.0\.0\.1:51930;/);
  assert.equal(response.headers.get('referrer-policy'), 'no-referrer');
  const code = new URL(response.headers.get('location')).searchParams.get('code');
  assert.equal((await redeem(f, flow, code, { code_verifier: newToken() })).status, 400);
  assert.equal((await redeem(f, flow, code, { resource: f.url('/zuoyebang/mcp') })).status, 400);
  const exchange = await redeem(f, flow, code);
  assert.equal(exchange.status, 200);
  assert.equal((await exchange.json()).expires_in, 3600);
  assert.equal((await redeem(f, flow, code)).status, 400);
});

test('Google-shaped confidential OAuth keeps the WeChat resource separate from question search', async (t) => {
  const f = await fixture(t);
  const reply = 'https://oauth-redirect.googleusercontent.com/r/stickos-isolated';
  const registration = await register(f, { client_name: 'Gemini test client', redirect_uris: [reply],
    token_endpoint_auth_method: 'client_secret_post' });
  assert.equal(registration.status, 201);
  const client = await registration.json();
  assert.equal(client.token_endpoint_auth_method, 'client_secret_post');
  assert.equal(typeof client.client_secret, 'string');

  const ambiguous = new URLSearchParams({ client_id: client.client_id, redirect_uri: reply, response_type: 'code',
    code_challenge_method: 'S256', code_challenge: pkceChallenge(newToken()), scope: 'offline_access' });
  const untargeted = await f.fetchPath('/oauth/authorize?' + ambiguous);
  assert.equal(untargeted.status, 400);
  assert.equal((await untargeted.json()).error, 'invalid_target');
  const wrongScope = await begin(f, { client, reply, service: 'zuoyebang', scope: 'wechat:read' });
  assert.equal(wrongScope.response.status, 400);
  assert.equal(JSON.parse(wrongScope.html).error, 'invalid_scope');

  const flow = await begin(f, { client, reply, scope: 'wechat:read offline_access' });
  assert.equal(flow.response.status, 200);
  assert.match(flow.html, /微信小号/);
  assert.doesNotMatch(flow.html, /作业帮/);
  const approved = await authorize(f, flow, f.totp(), { allowSend: false });
  assert.equal(approved.status, 303);
  const callback = new URL(approved.headers.get('location'));
  assert.equal(callback.origin + callback.pathname, reply);
  assert.equal(callback.searchParams.get('iss'), f.url(''));
  assert.equal(callback.searchParams.get('state'), 'synthetic-state');
  const code = callback.searchParams.get('code');
  assert.equal((await redeem(f, flow, code)).status, 401);
  const credentials = { client_secret: client.client_secret };
  const other = f.url('/zuoyebang/mcp');
  assert.equal((await redeem(f, flow, code, { ...credentials, resource: other })).status, 400);
  const tokenResponse = await redeem(f, flow, code, credentials);
  assert.equal(tokenResponse.status, 200);
  const tokens = await tokenResponse.json();
  assert.equal(tokens.scope, 'wechat:read offline_access');
  const wechat = await mcp(t, flow.resource, tokens.access_token);
  assert.ok((await wechat.listTools()).tools.some(tool => tool.name === 'wechat_get_messages'));
  assert.equal((await f.fetchPath('/zuoyebang/mcp', { headers: { Authorization: 'Bearer ' + tokens.access_token } })).status, 401);
});

test('delegating single-message confirmation requires separate owner consent for this client and WeChat grant', async (t) => {
  const f = await fixture(t, { managed: true });
  const grantId = result => decodeJwt(result.tokens.access_token).sid;
  const mayConfirm = (result, client = result.flow.client.client_id, resource = result.flow.resource, now = f.now()) =>
    f.state.clientMayConfirmSend(grantId(result), client, resource, now);
  const original = await issue(f);
  assert.match(original.flow.html, /<input type="checkbox" name="allow_client_confirmation" value="yes">/);
  assert.ok(!mayConfirm(original));
  const options = { client: original.flow.client, clientConfirmation: true };
  for (const fields of [{ allowSend: false }, { scope: 'wechat:read' }, { service: 'zuoyebang' }]) {
    f.next(60_000);
    const denied = await issue(f, { ...options, ...fields });
    assert.ok(!mayConfirm(denied));
    if (fields.allowSend !== false) assert.doesNotMatch(denied.flow.html, /name="allow_client_confirmation"/);
    assert.ok(!denied.tokens.scope.includes('wechat:send'));
  }
  f.next(60_000);
  const approved = await issue(f, options);
  assert.ok(mayConfirm(approved));
  assert.ok(!mayConfirm(original));
  assert.ok(!mayConfirm(approved, 'different-client'));
  assert.ok(!mayConfirm(approved, approved.flow.client.client_id, f.url('/zuoyebang/mcp')));
  assert.ok(!mayConfirm(approved, approved.flow.client.client_id, approved.flow.resource,
    f.state.getGrant(grantId(approved)).expires));
  const revoked = await f.fetchPath('/oauth/revoke', { method: 'POST', headers: form,
    body: new URLSearchParams({ token: approved.tokens.access_token, client_id: approved.flow.client.client_id }) });
  assert.equal(revoked.status, 200);
  assert.ok(!mayConfirm(approved));
});

test('WeChat discovery publishes one resource issuer and binds codes and token rotation to it', async (t) => {
  const f = await fixture(t);
  const oauthBase = '/oauth/wechat';
  const issuer = f.url(oauthBase);
  const read = async path => (await f.fetchPath(path)).json();
  const metadataSuffix = '/.well-known/oauth-authorization-server';
  const discovery = await read(metadataSuffix + oauthBase);
  assert.deepEqual(await read(oauthBase + metadataSuffix), discovery);
  assert.equal(discovery.issuer, issuer);
  assert.equal(discovery.authorization_endpoint, issuer + '/authorize');
  assert.equal(discovery.registration_endpoint, issuer + '/register');
  assert.equal(discovery.token_endpoint, issuer + '/token');
  assert.deepEqual(discovery.scopes_supported, ['wechat:read', 'wechat:send', 'offline_access']);
  assert.ok((await read(metadataSuffix)).scopes_supported.includes('zuoyebang:search'));

  const reply = 'https://oauth-redirect.googleusercontent.com/r/stickos-scoped-fixture';
  const registration = await register(f, { redirect_uris: [reply], token_endpoint_auth_method: 'client_secret_post' }, oauthBase);
  assert.equal(registration.status, 201);
  const client = await registration.json();
  const options = { oauthBase, client, reply };
  const wrongScope = await begin(f, { ...options, scope: 'zuoyebang:search offline_access' });
  assert.equal(wrongScope.response.status, 400);
  assert.equal(JSON.parse(wrongScope.html).error, 'invalid_scope');
  const wrongResource = await begin(f, { ...options, service: 'zuoyebang', scope: 'wechat:read' });
  assert.equal(wrongResource.response.status, 400);
  assert.equal(JSON.parse(wrongResource.html).error, 'invalid_target');

  const flow = await begin(f, { ...options, scope: discovery.scopes_supported.join(' ') });
  assert.equal(flow.response.status, 200);
  assert.match(flow.response.headers.get('set-cookie'), /Path=\/oauth\/wechat\/authorize/);
  assert.ok(flow.html.includes('<form action="/oauth/wechat/authorize"'));
  assert.equal((await authorize(f, { ...flow, oauthBase: '/oauth' })).status, 403);
  const confirmed = await authorize(f, flow, f.totp(), { allowSend: false });
  assert.equal(confirmed.status, 303);
  const callback = new URL(confirmed.headers.get('location'));
  assert.equal(callback.searchParams.get('iss'), issuer);
  assert.equal(callback.searchParams.get('state'), 'synthetic-state');
  const code = callback.searchParams.get('code');
  const credentials = { client_secret: client.client_secret };
  assert.equal((await redeem(f, { ...flow, oauthBase: '/oauth' }, code, credentials)).status, 400);
  const redeemed = await redeem(f, flow, code, credentials);
  assert.equal(redeemed.status, 200);
  const tokens = await redeemed.json();
  assert.equal(tokens.scope, 'wechat:read offline_access');
  const wechat = await mcp(t, flow.resource, tokens.access_token);
  assert.ok((await wechat.listTools()).tools.some(tool => tool.name === 'wechat_get_messages' && tool.annotations?.readOnlyHint));
  assert.equal((await f.fetchPath('/zuoyebang/mcp', { headers: { Authorization: 'Bearer ' + tokens.access_token } })).status, 401);

  const refresh = (base, token) => f.fetchPath(base + '/token', { method: 'POST', headers: form,
    body: new URLSearchParams({ grant_type: 'refresh_token', client_id: client.client_id, refresh_token: token, ...credentials }) });
  assert.equal((await refresh('/oauth', tokens.refresh_token)).status, 400);
  const rotation = await refresh(oauthBase, tokens.refresh_token);
  assert.equal(rotation.status, 200);
  const rotated = await rotation.json();
  assert.notEqual(rotated.refresh_token, tokens.refresh_token);
  assert.equal(rotated.scope, tokens.scope);
  const revoke = await f.fetchPath(oauthBase + '/revoke', { method: 'POST', headers: form,
    body: new URLSearchParams({ token: rotated.refresh_token, client_id: client.client_id, ...credentials }) });
  assert.equal(revoke.status, 200);
  assert.equal((await refresh(oauthBase, rotated.refresh_token)).status, 400);
});

test('five failures lock the IP for fifteen minutes, and factors are one-use', async (t) => {
  const f = await fixture(t);
  const first = await begin(f);
  for (let index = 0; index < 5; index++) {
    const response = await authorize(f, first, f.wrongTotp());
    assert.equal(response.status, index === 4 ? 429 : 401);
    if (index === 4) assert.equal(response.headers.get('retry-after'), '900');
  }
  assert.equal((await authorize(f, first)).status, 429);
  f.next(15 * 60_000);
  const next = await begin(f, { client: first.client });
  assert.equal((await authorize(f, next)).status, 303);
  const other = await begin(f, { client: first.client });
  assert.equal((await authorize(f, other)).status, 401);
  assert.equal((await authorize(f, other, f.recovery[0], { factor: 'recovery' })).status, 303);
  const repeat = await begin(f, { client: first.client });
  assert.equal((await authorize(f, repeat, f.recovery[0], { factor: 'recovery' })).status, 401);
});

test('refresh rotation revokes credential family on replay and audience is isolated', async (t) => {
  const f = await fixture(t);
  const { flow, tokens } = await issue(f);
  const call = (accessToken, path = '/wechat/mcp') =>
    f.fetchPath(path, { headers: { Authorization: 'Bearer ' + accessToken } });
  assert.equal((await call(tokens.access_token, '/yorozuya/mcp')).status, 401);
  assert.equal((await call(tokens.refresh_token)).status, 401);
  assert.equal((await call(tokens.access_token)).status, 405);

  const log = t.mock.method(console, 'log', () => {});
  const refresh = (token, scope, fields = {}) => f.fetchPath('/oauth/token', { method: 'POST', headers: form,
    body: new URLSearchParams({ grant_type: 'refresh_token', refresh_token: token, client_id: flow.client.client_id,
      resource: flow.resource, ...(scope ? { scope } : {}), ...fields }) });
  assert.equal((await refresh('synthetic-malformed-token')).status, 400);
  assert.equal((await refresh(tokens.refresh_token, '', { client_id: 'synthetic-unregistered-client' })).status, 401);
  assert.equal((await refresh(tokens.refresh_token, '', { resource: 'https://synthetic-invalid-target.test/mcp' })).status, 400);
  const rotated = await refresh(tokens.refresh_token, 'wechat:read');
  assert.equal(rotated.status, 200);
  const update = await rotated.json();
  assert.notEqual(update.refresh_token, tokens.refresh_token);
  assert.equal((await refresh(update.refresh_token, 'wechat:read wechat:send')).status, 400);
  assert.equal((await refresh(tokens.refresh_token)).status, 400);
  assert.equal((await call(update.access_token)).status, 401);
  const audits = log.mock.calls.map(call => JSON.parse(call.arguments[0])).filter(entry => entry.event === 'oauth_refresh');
  const client = sha256(flow.client.client_id).slice(0, 12);
  assert.deepEqual(audits, [
    { event: 'oauth_refresh', status: 400, outcome: 'invalid_token', client },
    { event: 'oauth_refresh', status: 401, outcome: 'invalid_client' },
    { event: 'oauth_refresh', status: 400, outcome: 'invalid_target', client },
    { event: 'oauth_refresh', status: 200, outcome: 'rotated', client, resource: 'wechat' },
    { event: 'oauth_refresh', status: 400, outcome: 'invalid_scope', client, resource: 'wechat' },
    { event: 'oauth_refresh', status: 400, outcome: 'refresh_replay', client, resource: 'wechat' },
  ]);
});

test('WeChat tools enforce scope, whitelist, idempotency and rolling send quota', async (t) => {
  const f = await fixture(t);
  const { flow, tokens } = await issue(f);
  const client = await mcp(t, flow.resource, tokens.access_token);
  const { tools } = await client.listTools();
  assert.equal(tools.length, 6);
  for (const tool of tools) {
    const send = tool.name === 'wechat_send_message';
    assert.equal(tool.annotations.readOnlyHint, !send);
    assert.equal(tool.annotations.destructiveHint, send);
    if (send) assert.equal(tool.annotations.idempotentHint, true);
  }
  for (const [name, args] of Object.entries({
    wechat_list_chats: {},
    wechat_get_messages: { chatId: 'filehelper' },
    wechat_search_contacts: { query: '测试' },
    wechat_list_groups: {},
    wechat_list_send_whitelist: {},
  })) assert.equal((await client.callTool({ name, arguments: args })).isError ?? false, false);
  const send = async (chatId, idempotencyKey, text = 'Synthetic private test message') =>
    JSON.parse((await client.callTool({ name: 'wechat_send_message', arguments: { chatId, text, idempotencyKey } })).content[0].text);
  assert.equal((await send('outside-whitelist', 'denied')).error, 'recipient_not_allowed');
  const accepted = await send('filehelper');
  assert.equal(accepted.state, 'accepted');
  assert.equal((await send('filehelper', accepted.idempotencyKey)).sendId, accepted.sendId);
  assert.equal(f.calls.filter(({ path, method }) => path === '/sends' && method === 'POST').length, 1);
  assert.equal((await send('filehelper', accepted.idempotencyKey, 'different content')).error, 'idempotency_conflict');
  for (let index = 0; index < 4; index++) assert.equal((await send('filehelper', 'send-' + index)).state, 'accepted');
  assert.equal(f.receipts.size, 5);
  assert.equal((await send('filehelper', 'sixth-send')).error, 'send_rate_limited');
  f.next(60_000);
  assert.equal((await send('filehelper', 'sixth-send')).state, 'accepted');

  const readOnly = await issue(f, { allowSend: false });
  const reader = await mcp(t, readOnly.flow.resource, readOnly.tokens.access_token);
  const denied = await reader.callTool({ name: 'wechat_send_message', arguments: { chatId: 'filehelper', text: 'do not submit' } });
  assert.equal(JSON.parse(denied.content[0].text).error, 'insufficient_scope');
});

test('HTTP proxy streams SSE with its own upstream credential', async (t) => {
  const f = await fixture(t);
  const { flow, tokens } = await issue(f, { service: 'yorozuya' });
  const response = await fetch(flow.resource, { headers: { Authorization: 'Bearer ' + tokens.access_token, Accept: 'text/event-stream' } });
  assert.equal(response.status, 200);
  assert.equal(response.headers.get('x-accel-buffering'), 'no');
  assert.equal(f.getUpstreamAuth(), 'Bearer ' + f.daemonToken);
  const stream = response.body.getReader();
  const first = new TextDecoder().decode((await stream.read()).value);
  assert.match(first, /first message/);
  assert.doesNotMatch(first, /last message/);
  await stream.cancel();
});
