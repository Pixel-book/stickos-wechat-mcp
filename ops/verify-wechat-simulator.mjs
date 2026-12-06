import assert from 'node:assert/strict';
import { execFile, spawn } from 'node:child_process';
import { createCipheriv, createHash, createHmac, randomBytes } from 'node:crypto';
import { once } from 'node:events';
import { existsSync } from 'node:fs';
import { mkdir, mkdtemp, readFile, rm } from 'node:fs/promises';
import { createServer } from 'node:http';
import { tmpdir } from 'node:os';
import { basename, join, resolve } from 'node:path';
import { createInterface } from 'node:readline';
import { setTimeout as delay } from 'node:timers/promises';
import { fileURLToPath } from 'node:url';
import { promisify } from 'node:util';
import { gunzipSync } from 'node:zlib';
import { Client } from '@modelcontextprotocol/sdk/client/index.js';
import { StreamableHTTPClientTransport, StreamableHTTPError } from '@modelcontextprotocol/sdk/client/streamableHttp.js';
import Database from 'better-sqlite3';
import QRCode from 'qrcode';
import { hubSchema, writeNewPrivateFile } from '../dist/config.js';
import { base32Encode, hashMasterPassword, newRecoveryCode, newToken, pkceChallenge, recoveryHash, sha256, totpAtStep } from '../dist/credentials.js';
import { createHub } from '../dist/main.js';
import { WxApiError } from '../dist/wechat-api.js';
import { createLoginBroker, loginBrokerSchema } from '../dist/wechat-login.js';
import { officeMimeTypes } from '../dist/wechat-media.js';
import { MediaWork } from '../dist/wechat-media-work.js';
import { resolveMessageDay } from '../dist/wechat-message-date.js';
import { syntheticPdf } from './wechat-pdf-fixture.mjs';
import { verifyLive } from './verify-live.mjs';

const chatSendOnly = process.argv[3] === '--chat-send-only';
const stickerSourcePolicy = chatSendOnly ? undefined : process.argv[3];
const stickerSourceOnly = process.argv[4] === '--source-only';
assert.ok(process.argv[2] && [undefined, 'classic', 'numeric'].includes(stickerSourcePolicy)
  && (process.argv.length <= 4 || process.argv.length === 5 && stickerSourcePolicy && stickerSourceOnly),
  'Usage: node ops/verify-wechat-simulator.mjs /path/to/wx-dev [--chat-send-only | classic|numeric [--source-only]]');
const binary = resolve(process.argv[2]);
assert.match(basename(binary), /^wx-dev(?:\.exe)?$/);
process.umask(0o077);
const root = await mkdtemp(join(tmpdir(), 'stickos-native-acceptance-'));
const nativeRuntime = join(root, 'native-runtime');
const children = [];
const servers = [];
const accountId = 'stickos-fixture';
const otherId = 'other-fixture';
const primary = '/v1/accounts/' + accountId;
const secondary = '/v1/accounts/' + otherId;
const manage = '/wechat/manage';
let hub;
let mcp;
let secondaryMcp;
let broker;
let scenarioDatabase;

function localOrigin(value) {
  const url = new URL(value);
  assert.equal(url.protocol, 'http:');
  assert.equal(url.hostname, '127.0.0.1');
  assert.equal(url.origin, value);
  return value;
}

async function simulator(role, ...args) {
  const child = spawn(binary, [role, '--data-dir', join(root, 'native'), ...args], {
    stdio: ['ignore', 'pipe', 'pipe'], env: { ...process.env, XDG_RUNTIME_DIR: nativeRuntime },
  });
  const finished = once(child, 'close');
  children.push({ child, finished });
  child.stderr.resume();
  const stdout = createInterface({ input: child.stdout });
  const record = await Promise.race([
    once(stdout, 'line', { signal: AbortSignal.timeout(20_000) }).then(([line]) => JSON.parse(line)),
    finished.then(([code]) => { throw new Error(`Simulator ${role} exited at startup (${code})`); }),
  ]);
  stdout.close();
  child.stdout.resume();
  assert.equal(record.state, 'ready');
  return record;
}

async function loopback(app) {
  const server = createServer(app);
  servers.push(server);
  await listen(server, 0);
  return { server, origin: 'http://127.0.0.1:' + server.address().port, port: server.address().port };
}

async function listen(server, port) {
  server.listen(port, '127.0.0.1');
  await once(server, 'listening');
}

async function closeServer(server) {
  if (!server.listening) return;
  const closed = once(server, 'close');
  server.close();
  server.closeAllConnections();
  await closed;
}

async function poll(label, action, timeout = 30_000) {
  const deadline = Date.now() + timeout;
  do {
    const ready = await action();
    if (ready) return ready;
    await delay(250);
  } while (Date.now() < deadline);
  assert.fail('Timed out: ' + label);
}

async function request(origin, path, options = {}) {
  assert.match(path, /^\/(?!\/)/);
  const { status = 200, token, body, headers, method = body === undefined ? 'GET' : 'POST', timeout = 12_000 } = options;
  const encoded = body === undefined || body instanceof URLSearchParams || body instanceof FormData ? body : JSON.stringify(body);
  const result = await fetch(localOrigin(origin) + path, { method, body: encoded, redirect: 'manual', signal: AbortSignal.timeout(timeout),
    headers: { Connection: 'close', ...headers, ...(token ? { Authorization: 'Bearer ' + token } : {}),
      ...(typeof encoded === 'string' ? { 'Content-Type': 'application/json' } : {}) } });
  const supported = Array.isArray(status) ? status : [status];
  if (!supported.includes(result.status)) {
    const value = await result.json().catch(() => undefined);
    const code = value?.error?.code ?? value?.error;
    const reason = typeof code === 'string' && /^[a-z_]{1,70}$/.test(code) ? ` (${code})` : '';
    assert.fail(`${method} ${path.split('?')[0]} returned HTTP ${result.status}${reason}`);
  }
  return result;
}

function field(html, name) {
  const value = new RegExp('name="' + name + '" value="([^"]+)"').exec(html)?.[1];
  assert.ok(value, 'Missing form field ' + name);
  return value;
}

function cookie(response, name) {
  const value = new RegExp(name + '=[A-Za-z0-9_-]{43}').exec(response.headers.get('set-cookie') ?? '')?.[0];
  assert.ok(value, 'Missing session cookie ' + name);
  return value;
}

function markSyntheticMessageType(db, account, xml, type = 49) {
  // The pinned simulator control only creates text messages. Update the one
  // synthetic sync command before notifying its unchanged Rust hub.
  return db.transaction(() => {
    const fixture = Buffer.from(xml);
    const matches = db.prepare('SELECT sequence, command FROM changes WHERE account=? ORDER BY sequence DESC LIMIT 64').all(account)
      .map(row => ({ row, command: JSON.parse(row.command) }))
      .filter(({ command }) => command.id === 5 && Buffer.from(command.payload).includes(fixture));
    assert.equal(matches.length, 1, 'Expected one synthetic sync command containing the fixture');
    const { row, command } = matches[0];
    const payload = Buffer.from(command.payload);
    let cursor = 0;
    const readSmallVarint = () => {
      let value = 0;
      for (let shift = 0; shift <= 14; shift += 7) {
        const byte = payload[cursor++];
        assert.ok(byte !== undefined);
        value |= (byte & 127) << shift;
        if ((byte & 128) === 0) return value;
      }
      assert.fail('Unexpected fixture header');
    };
    assert.equal(readSmallVarint(), 8);
    assert.equal(readSmallVarint(), 1);
    for (const tag of [18, 26]) {
      assert.equal(readSmallVarint(), tag);
      const length = readSmallVarint();
      cursor += length;
    }
    assert.equal(readSmallVarint(), 32);
    assert.equal(payload[cursor], 1);
    const encodedType = [];
    for (; type > 127; type >>>= 7) encodedType.push((type & 127) | 128);
    encodedType.push(type);
    command.payload = [...Buffer.concat([payload.subarray(0, cursor), Buffer.from(encodedType), payload.subarray(cursor + 1)])];
    const encoded = JSON.stringify(command);
    assert.equal(db.prepare('UPDATE changes SET command=? WHERE account=? AND sequence=? AND command=?')
      .run(encoded, account, row.sequence, row.command).changes, 1);
    const message = db.prepare('UPDATE messages SET command=? WHERE account=? AND command=? RETURNING server_id')
      .get(encoded, account, row.command);
    assert.ok(message?.server_id);
    return message.server_id;
  }).immediate();
}

acceptance: try {
  await mkdir(nativeRuntime, { mode: 0o700 });
  const scenario = await simulator('upstream');
  const transport = await simulator('hub', '--upstream', scenario.upstream);
  const upstream = localOrigin('http://' + scenario.upstream);
  const native = localOrigin(transport.endpoint);
  const control = (await readFile(scenario.controlTokenFile, 'utf8')).trim();
  const nativeOwner = (await readFile(transport.tokenFile, 'utf8')).trim();
  const nativeCall = (path, options) => request(native, path, { token: nativeOwner, ...options });
  const controlCall = (body) => request(upstream, '/control', { token: control, body });
  const nativeStatus = await (await nativeCall('/v1/status')).json();
  assert.equal(nativeStatus.version.backend, 'simulator');
  assert.equal(nativeStatus.version.nativeLogin, false);
  const scenarioState = await (await request(upstream, '/state', { token: control })).json();
  let scenarioClock = scenarioState.clock;
  async function advanceScenarioTo(target) {
    assert.ok(Number.isSafeInteger(scenarioClock) && scenarioClock <= target);
    while (scenarioClock < target) {
      const seconds = Math.min(86_400, target - scenarioClock);
      const result = await (await controlCall({ op: 'advance', seconds })).json();
      assert.equal(result.clock, scenarioClock + seconds);
      scenarioClock = result.clock;
    }
  }
  await advanceScenarioTo(Math.floor(Date.now() / 1000));
  await nativeCall('/v1/accounts', { body: { id: accountId }, status: [200, 201] });
  await nativeCall('/v1/accounts', { body: { id: otherId }, status: [200, 201] });

  async function grant(name, scopes, account = accountId) {
    const created = await (await nativeCall('/v1/tokens', { body: { name, accounts: [account], scopes }, status: [200, 201] })).json();
    assert.match(created.token, /^[a-f0-9]{64}$/);
    const path = join(root, name + '.key');
    writeNewPrivateFile(path, created.token + '\n');
    return path;
  }
  const nativeTokenFile = await grant('gateway', ['read', 'media', 'send']);
  const readTokenFile = await grant('operator-read', ['read']);
  const loginTokenFile = await grant('operator-login', ['login']);
  const otherRead = await grant('other-read', ['read'], otherId);
  const otherLogin = await grant('other-login', ['login'], otherId);
  const scoped = (await readFile(nativeTokenFile, 'utf8')).trim();
  await request(native, primary + '/login-attempts', { token: scoped, body: {}, status: 403 });
  await request(native, secondary, { token: scoped, status: 403 });
  await request(native, primary, { token: (await readFile(otherRead, 'utf8')).trim(), status: 403 });

  const operatorKey = join(root, 'operator.key');
  writeNewPrivateFile(operatorKey, newToken());
  const archiveKey = join(root, 'archive.key');
  writeNewPrivateFile(archiveKey, newToken());
  const relayKey = join(root, 'relay.key');
  const relayCredential = newToken();
  writeNewPrivateFile(relayKey, relayCredential);
  const relayed = [];
  const relay = await loopback(async (req, res) => {
    if (req.url !== '/v1/messages' || req.method !== 'POST' || req.headers.authorization !== 'Bearer ' + relayCredential) {
      res.writeHead(401); res.end(); return;
    }
    const chunks = [];
    for await (const chunk of req) chunks.push(chunk);
    relayed.push(JSON.parse(Buffer.concat(chunks).toString('utf8')));
    res.writeHead(200, { 'Content-Type': 'application/json' });
    res.end(JSON.stringify({ id: 'a'.repeat(64), state: 'pending', read_by_user: null }));
  });
  const operator = await loopback();
  let advanceOperatorTime = 0;
  const operatorConfig = loginBrokerSchema.parse({ port: operator.port, nativeEndpoint: native + '/v1',
    accessTokenFile: operatorKey, stateDir: join(root, 'operator-state'), accounts: [{ id: accountId, readTokenFile, loginTokenFile },
      { id: otherId, readTokenFile: otherRead, loginTokenFile: otherLogin }] });
  const startBroker = () => createLoginBroker(operatorConfig, () => Date.now() + advanceOperatorTime);
  broker = startBroker();
  operator.server.on('request', broker.app);
  const { origin, port, server } = await loopback();
  const factor = base32Encode(Buffer.from(newToken(), 'base64url').subarray(0, 20));
  const secondaryRecovery = newRecoveryCode();
  const mediaRecovery = newRecoveryCode();
  const draftRecovery = newRecoveryCode();
  const largeDraftRecovery = newRecoveryCode();
  const authChatRecovery = newRecoveryCode();
  const auth = { version: 1, totpSecret: factor, tokenSecret: newToken(), masterPasswordHash: hashMasterPassword(newToken()),
    requireMasterPassword: false, recoveryCodeHashes: [secondaryRecovery, mediaRecovery, draftRecovery, largeDraftRecovery, authChatRecovery,
      ...Array.from({ length: 3 }, newRecoveryCode)].map(recoveryHash) };
  const callbackOrigin = 'https://dot-callback.stickos.test';
  const eventKey = Buffer.from(newToken(), 'base64url');
  const webhookReceipts = [];
  const syntheticReceiver = async (url, body, headers, permitted) => {
    assert.equal(url.href, callbackOrigin + '/events');
    assert.ok(permitted());
    const signature = createHmac('sha256', eventKey).update(headers['webhook-id'] + '.' + headers['webhook-timestamp'] + '.' + body).digest('base64');
    assert.equal(headers['webhook-signature'], 'v1,' + signature);
    const received = JSON.parse(body);
    if (received.type === 'verification') return { status: 200, body: JSON.stringify({ challenge: received.challenge }) };
    assert.equal(received.eventId, headers['webhook-id']);
    webhookReceipts.push(received);
    return { status: 204, body: '' };
  };
  const config = hubSchema.parse({ publicOrigin: origin, port, statePath: join(root, 'oauth.db'),
    wechat: { accountId, endpoint: native + '/v1', tokenFile: nativeTokenFile, sendWhitelist: ['filehelper'], sendsPerMinute: 8, management: {
      keyFile: archiveKey, dataDir: join(root, 'vault'), pollMs: 60_000, loginBroker: { endpoint: operator.origin, tokenFile: operatorKey },
      additionalAccounts: [{ accountId: otherId, tokenFile: otherRead, label: 'Secondary synthetic profile', remote: {} }],
      notifications: { endpoint: relay.origin, tokenFile: relayKey, accountIds: [accountId] },
      eventWebhooks: { callbackOrigins: [callbackOrigin] },
    } } });
  hub = createHub(config, auth, Date.now, syntheticReceiver);
  server.on('request', hub.app);
  const web = (path, options) => request(origin, path, options);
  const form = (path, session, values) => web(path, { status: 303, headers: { Origin: origin, Cookie: session }, body: new URLSearchParams(values) });
  const usedSteps = new Set();
  function nextCode() {
    const current = Math.floor(Date.now() / 30_000);
    const step = [current - 1, current, current + 1].find(value => !usedSteps.has(value));
    assert.notEqual(step, undefined, 'An unused test TOTP slot is required');
    usedSteps.add(step);
    return totpAtStep(factor, step);
  }
  async function signIn() {
    const start = await web(manage);
    const entered = await form(manage + '/session', cookie(start, 'wx_manage_begin'), {
      csrf: field(await start.text(), 'csrf'), code: nextCode(),
    });
    return cookie(entered, 'wx_manage_sid');
  }
  await web(manage + '/qr', { status: 401 });
  let sid = await signIn();
  const getDashboard = async () => (await web(manage, { headers: { Cookie: sid } })).text();
  const ownerFields = (html) => ({ account: field(html, 'account'), csrf: field(html, 'csrf') });
  let owner = ownerFields(await getDashboard());
  assert.equal(owner.account, accountId);
  const started = await form(manage + '/login', sid, owner);
  assert.equal(started.headers.get('location'), manage + '/login?status=login_started');
  const qr = await poll('protected synthetic QR', async () => {
    const response = await web(manage + '/qr', { status: [200, 404], headers: { Cookie: sid } });
    return response.ok && response;
  });
  assert.match(qr.headers.get('cache-control'), /no-store/);
  assert.equal(qr.headers.get('content-type'), 'image/png');
  const qrBytes = Buffer.from(await qr.arrayBuffer());
  assert.ok(qrBytes.length > 100);
  const notice = await poll('automatic QR notice for the isolated relay', () => relayed.find(item => item.text.includes('二维码已准备好')), 45_000);
  assert.equal(notice.topic, 'development.status');
  assert.ok(notice.text.endsWith(origin + manage));
  assert.doesNotMatch(notice.text, /agentwechat-simulator:|qr\?|base64|sim_mei|stickos-fixture/);
  assert.ok(notice.expires_ms > Date.now());

  await closeServer(operator.server);
  operator.server.off('request', broker.app);
  broker.close();
  broker = startBroker();
  operator.server.on('request', broker.app);
  await listen(operator.server, operator.port);
  const afterBrokerRestart = await web(manage + '/qr', { headers: { Cookie: sid } });
  assert.deepEqual(Buffer.from(await afterBrokerRestart.arrayBuffer()), qrBytes);

  const fixtureAccount = hub.wechatAccounts.primary;
  const interrupted = await fixtureAccount.api.upload('interrupted.txt', 'text/plain', Buffer.from('synthetic interrupted upload'));
  const unrelated = await fixtureAccount.api.upload('independent.txt', 'text/plain', Buffer.from('synthetic unrelated upload'));
  await closeServer(server);
  server.off('request', hub.app);
  const attempt = fixtureAccount.vault.beginUpload(Date.now() - 60_001);
  assert.ok(attempt);
  fixtureAccount.vault.recordUpload(attempt, interrupted.id);
  hub.close();
  hub = createHub(config, auth, Date.now, syntheticReceiver);
  server.on('request', hub.app);
  await listen(server, port);
  await poll('known staged attachment released on startup', () => hub.wechatAccounts.primary.retention().stagingUploads.pending === 0);
  const release = (upload) => nativeCall(primary + '/uploads/' + encodeURIComponent(upload.id), { method: 'DELETE', token: scoped });
  assert.deepEqual(await (await release(interrupted)).json(), { released: false });
  assert.deepEqual(await (await release(unrelated)).json(), { released: true });
  await web(manage + '/qr', { status: 401, headers: { Cookie: sid } });
  sid = await signIn();
  owner = ownerFields(await getDashboard());
  const afterHubRestart = await web(manage + '/qr', { headers: { Cookie: sid } });
  assert.deepEqual(Buffer.from(await afterHubRestart.arrayBuffer()), qrBytes);
  await controlCall({ op: 'login', account: accountId, status: 'scanned' });
  await poll('phone approval interface', async () => (await (await web(manage + '/login', { headers: { Cookie: sid } })).text()).includes('请在手机确认'));
  await controlCall({ op: 'login', account: accountId, status: 'approved' });
  const currentNative = () => nativeCall(primary).then(result => result.json());
  await poll('native signed in', async () => (await currentNative()).connection === 'online', 75_000);
  const resource = origin + '/wechat/mcp';
  const backoffs = new WeakMap();
  if (stickerSourceOnly) {
    scenarioDatabase = new Database(join(root, 'native', 'upstream.sqlite'), { fileMustExist: true, timeout: 3000 });
    mcp = (await authorize(resource, 'wechat:read', draftRecovery)).client;
    // A separate index test uses the simulator owner's normal local sync operation.
    await verifyStickerSourcePolicy(mcp, async () => {
      const operation = await (await nativeCall(primary + '/sync', { method: 'POST' })).json();
      assert.ok(typeof operation.id === 'string' && operation.id.length > 0);
      const path = primary + '/operations/' + encodeURIComponent(operation.id);
      await poll('explicit native sync finished before reading the sticker', async () => {
        const current = await (await nativeCall(path)).json();
        assert.ok(!['failed', 'expired', 'rejected', 'cancelled'].includes(current.state), 'The isolated native sync did not succeed');
        return current.state === 'succeeded';
      }, 75_000);
    });
    console.log('Completed the isolated sticker index probe via explicit sync. The full acceptance suite tests push separately.');
    break acceptance;
  }
  // The 3.2.1 upstream smoke allows up to 120 seconds for push catch-up.
  await poll('native push ready', async () => (await currentNative()).incomingTransport === 'simulator_push',
    stickerSourcePolicy === 'numeric' ? 120_000 : 30_000);
  await poll('native initial history synced', async () => {
    const page = await (await nativeCall(primary + '/threads/sim_mei/messages', { status: [200, 404] })).json();
    return page.items?.length > 0;
  });
  await hub.wechatAccounts.primary.check();
  const chatSendGrant = await authorize(resource, 'wechat:read wechat:send', authChatRecovery,
    'https://chatgpt.com/connector_platform_oauth_redirect');
  try { await verifyChatSendConfirmation(chatSendGrant.client); } finally { await chatSendGrant.client.close(); }
  if (chatSendOnly) break acceptance;
  const autoDownloadConfig = join(root, 'auto-download-hub.json');
  writeNewPrivateFile(autoDownloadConfig, JSON.stringify(config));
  const runPolicy = (...args) => promisify(execFile)(process.execPath,
    [fileURLToPath(new URL('./wechat-auto-download.mjs', import.meta.url)), ...args], {
      env: { ...process.env, MCP_HUB_CONFIG: autoDownloadConfig, MCP_HUB_SYSTEMD_CREDENTIALS: '0' }, timeout: 10_000,
    });
  const initialLimit = JSON.parse((await runPolicy('show')).stdout).currentBytes;
  assert.equal(initialLimit, 52_428_800);
  await assert.rejects(runPolicy('restrict', '17'), error => error.code === 1 && /differs from the expected value/.test(error.stderr));
  await request(native, primary + '/settings', {
    token: (await readFile(readTokenFile, 'utf8')).trim(), method: 'PATCH', body: { autoDownloadMaxBytes: 0 }, status: 403,
  });
  assert.equal(JSON.parse((await runPolicy('restrict', String(initialLimit))).stdout).currentBytes, 0);
  assert.equal(JSON.parse((await runPolicy('restore', String(initialLimit))).stdout).currentBytes, initialLimit);
  assert.equal(JSON.parse((await runPolicy('restrict', String(initialLimit))).stdout).currentBytes, 0);
  assert.equal((await (await nativeCall(secondary + '/settings')).json()).autoDownloadMaxBytes, initialLimit);
  assert.match(await getDashboard(), /<dt>原生附件自动下载<\/dt><dd>仅缩略图和语音<\/dd>/);
  const listener = { ...owner, chatId: 'sim_mei', listen: 'on' };
  await form(manage + '/policy', sid, listener);
  await hub.wechatAccounts.primary.pollOnce();

  async function authorize(resource, scope, recovery, callback = origin + '/callback') {
    const registration = await web('/oauth/register', { body: { client_name: 'Native simulator acceptance', redirect_uris: [callback] }, status: 201 });
    const { client_id } = await registration.json();
    const verifier = newToken();
    const query = new URLSearchParams({ client_id, redirect_uri: callback, response_type: 'code', resource,
      code_challenge: pkceChallenge(verifier), code_challenge_method: 'S256', scope, state: 'native-acceptance' });
    const consent = await web('/oauth/authorize?' + query);
    const allowed = await form('/oauth/authorize', cookie(consent, 'mcp_hub_consent'), {
      interaction: field(await consent.text(), 'interaction'), factor: recovery ? 'recovery' : 'totp',
      credential: recovery ?? nextCode(), action: 'approve', ...(scope.split(' ').includes('wechat:send') ? { allow_send: 'yes' } : {}),
    });
    const redirected = new URL(allowed.headers.get('location'));
    assert.equal(redirected.searchParams.get('iss'), origin);
    const token = await web('/oauth/token', { body: new URLSearchParams({ grant_type: 'authorization_code', client_id,
      code: redirected.searchParams.get('code'), redirect_uri: callback, resource, code_verifier: verifier }) });
    const { access_token } = await token.json();
    const headers = { Connection: 'close', Authorization: 'Bearer ' + access_token };
    const client = new Client({ name: 'real-rust-acceptance', version: '1.0.0' });
    const observedFetch = async (...args) => {
      const response = await fetch(...args);
      if (response.status === 429) {
        const seconds = Number(response.headers.get('retry-after'));
        if (Number.isInteger(seconds) && seconds > 0 && seconds <= 60) backoffs.set(client, Date.now() + seconds * 1000);
      }
      return response;
    };
    await client.connect(new StreamableHTTPClientTransport(new URL(resource), { requestInit: { headers }, fetch: observedFetch }));
    return { client, headers };
  }
  const primaryGrant = await authorize(resource, 'wechat:read wechat:send offline_access');
  mcp = primaryGrant.client;
  const { tools } = await mcp.listTools();
  assert.equal(tools.length, 31);
  assert.deepEqual(tools.find(item => item.name === 'wechat_decide_chat_send')?._meta?.ui?.visibility, ['app']);
  assert.ok(tools.every(tool => tool.outputSchema?.type === 'object'));
  const draftTool = tools.find(tool => tool.name === 'wechat_test_chat_attachment');
  assert.equal(draftTool?._meta?.ui?.resourceUri, 'ui://stickos/wechat-chat-draft-v23.html');
  assert.equal(tools.find(tool => tool.name === 'wechat_prepare_chat_attachment')?._meta?.ui?.resourceUri, 'ui://stickos/wechat-attachment-approval-v19.html');
  assert.equal(tools.find(tool => tool.name === 'wechat_prepare_chat_attachments')?._meta?.ui?.resourceUri, 'ui://stickos/wechat-attachment-batch-v16.html');
  for (const name of ['wechat_get_messages', 'wechat_search_messages']) {
    assert.deepEqual(tools.find(tool => tool.name === name).inputSchema.properties.source.enum, ['native', 'retained', 'recalled']);
  }
  async function callTool(request, client = mcp) {
    const invoke = () => client.callTool(request);
    try { return await invoke(); }
    catch (error) {
      const until = backoffs.get(client);
      if (!(error instanceof StreamableHTTPError) || error.code !== 429 || !error.message.includes('client_rate_limit') || !until) throw error;
      backoffs.delete(client);
      console.log('The isolated MCP client respected Retry-After before resuming ' + request.name + '.');
      await delay(Math.max(0, until - Date.now()));
      return invoke();
    }
  }
  async function tool(name, args = {}, client = mcp) {
    const outcome = await callTool({ name, arguments: args }, client);
    const data = JSON.parse(outcome.content[0].text);
    assert.equal(outcome.isError === true, false, 'MCP call failed: ' + name + (data.error ? ' (' + data.error + ')' : ''));
    assert.deepEqual(outcome.structuredContent, data, name + ' structured result and legacy JSON');
    return data;
  }

  async function verifyChatSendConfirmation(client) {
    const chatId = 'sim_mei';
    const db = new Database(join(root, 'native', 'upstream.sqlite'), { readonly: true, fileMustExist: true });
    try {
      const count = db.prepare('SELECT count(*) AS total FROM sends WHERE account=?');
      const before = count.get(accountId).total;
      const directory = await tool('wechat_get_contact', { contactId: chatId }, client);
      assert.equal(directory.id, chatId);
      const policy = () => tool('wechat_list_send_whitelist', { chatId }, client);
      const initial = await policy();
      assert.equal(initial.mode, 'approval');
      assert.ok(!initial.chatIds.includes(chatId));
      assert.equal(initial.clientSendAuthorized, true);
      assert.ok(!config.wechat.sendWhitelist.includes(chatId));
      const prepare = async (text, idempotencyKey) => {
        const result = await callTool({ name: 'wechat_send_message', arguments: { chatId, text, idempotencyKey } }, client);
        assert.ok(!result.isError, 'The synthetic ChatGPT session must be able to prepare this single text');
        assert.equal(result.structuredContent.state, 'awaiting_owner_approval');
        const { approvalId, ticket } = result._meta.sendConfirmation;
        assert.equal(approvalId, result.structuredContent.approvalId);
        assert.equal(typeof ticket, 'string');
        assert.ok(ticket.length >= 24);
        assert.ok(!JSON.stringify([result.content, result.structuredContent]).includes(ticket));
        return { approvalId, ticket };
      };
      const decide = (selected, decision) => callTool({ name: 'wechat_decide_chat_send',
        arguments: { ...selected, decision } }, client);
      const canceled = await prepare('Synthetic text canceled inside chat', 'rust-chat-cancel');
      assert.equal(count.get(accountId).total, before);
      assert.ok(!(await decide(canceled, 'cancel')).isError);
      const status = (approvalId) => tool('wechat_get_send_status', { approvalId }, client);
      assert.equal((await status(canceled.approvalId)).state, 'denied');
      await decide(canceled, 'approve');
      assert.equal(count.get(accountId).total, before, 'Canceling and replaying must never reach the synthetic upstream');

      const approvedText = 'Synthetic text approved inside chat';
      const selected = await prepare(approvedText, 'rust-chat-confirm');
      assert.equal(count.get(accountId).total, before);
      assert.ok(!(await decide(selected, 'approve')).isError);
      const delivered = await poll('native text receipt after in-chat confirmation', async () => {
        const receipt = await status(selected.approvalId);
        return receipt.sent === true && receipt;
      });
      const sent = await (await nativeCall(primary + '/sends/' + encodeURIComponent(delivered.sendId), { token: scoped })).json();
      assert.equal(sent.state, 'accepted');
      assert.equal(sent.destination, chatId);
      assert.match(sent.serverId, /^[1-9]\d{0,19}$/);
      assert.ok(db.prepare('SELECT 1 FROM sends WHERE account=? AND server_id=?').get(accountId, sent.serverId));
      const echoed = await poll('exact approved text appeared in the synthetic native conversation', async () => {
        const page = await (await nativeCall(primary + '/threads/' + chatId + '/messages', { token: scoped })).json();
        return page.items.find(item => item.serverId === sent.serverId);
      });
      assert.equal(echoed.body, approvedText);
      await decide(selected, 'approve');
      assert.equal((await status(selected.approvalId)).sendId, delivered.sendId);
      assert.equal(count.get(accountId).total, before + 1);
      const after = await policy();
      assert.equal(after.mode, initial.mode);
      assert.deepEqual(after.chatIds, initial.chatIds);
      console.log('Isolated Rust upstream: no sends before a decision; cancel and replay 0 sends; approve and replay 1 send with a matching native server ID. Recipient kept its original policy.');
    } finally { db.close(); }
  }

  async function verifyStickerSourcePolicy(client, sync) {
    const chatId = 'filehelper';
    const fixture = await readFile(new URL('./wechat-media-sample.png', import.meta.url));
    const checksum = createHash('md5').update(fixture).digest('hex');
    // The synthetic CDN URLs are only indexed and are never fetched.
    for (const [endpoint, allowed] of [['stodownload', stickerSourcePolicy === 'numeric'], ['preview', false]]) {
      const url = `https://vweixinf.tc.qq.com/1/42/${endpoint}`;
      const xml = `<msg><emoji cdnurl="${url}" len="${fixture.length}" md5="${checksum}"/></msg>`;
      await controlCall({ op: 'inbound', account: accountId, peer: chatId, body: xml, notify: false });
      const id = markSyntheticMessageType(scenarioDatabase, accountId, xml, 47);
      await sync();
      const received = await poll('native sticker with a synthetic numeric-CDN source', async () => (await tool('wechat_get_messages', { chatId }, client))
        .items.find(item => item.type === 47 && item.serverId === id));
      const batch = await tool('wechat_get_media_batch', { messages: [{ chatId, messageId: received.id }], includeContent: false }, client);
      const [item] = batch.items;
      if (allowed) {
        const [original] = item.assets;
        assert.equal(original.advertisedByteLength, fixture.length);
        assert.equal(original.downloadAvailability, 'owner_approval_required');
        assert.equal(original.jobId, undefined);
      } else {
        assert.equal(item.error, 'sticker_source_unsupported');
        assert.equal(item.nativeReason, 'sticker_source_not_allowed');
      }
    }
    console.log(`Native type 47 indexing matched the ${stickerSourcePolicy} source policy and created no download.`);
  }

  const verified = await tool('wechat_get_connection_status');
  assert.equal(verified.state, 'online');
  assert.equal(verified.notifications.state, 'queued');
  assert.equal(relayed.filter(item => item.text.includes('二维码已准备好')).length, 1);
  const liveView = /data-stream="([^"]+)"/.exec(await getDashboard())[1].replaceAll('&amp;', '&');
  const listenSince = hub.wechatAccounts.primary.vault.rule('sim_mei').listenSince;
  const subscriptionSelectors = ['wechat.message.received', 'wechat.message.recalled'].map(name => ({
    name, arguments: { chatId: 'sim_mei' }, delivery: { mode: 'webhook', url: callbackOrigin + '/events' },
  }));
  subscriptionSelectors.push({ name: 'wechat.connection.changed', arguments: {}, delivery: { mode: 'webhook', url: callbackOrigin + '/events' } });
  const subscriptionRpc = async (method, params) => {
    const reply = await web('/wechat/mcp', { headers: { ...primaryGrant.headers, Accept: 'application/json, text/event-stream' },
      body: { jsonrpc: '2.0', id: 1, method, params } });
    return (await reply.json()).result;
  };
  for (const selector of subscriptionSelectors) {
    const created = await subscriptionRpc('events/subscribe', { ...selector, delivery: { ...selector.delivery,
      secret: 'whsec_' + eventKey.toString('base64') } });
    assert.ok(created?.id.startsWith('sub_'));
  }
  const firstListeningSecond = Math.max(scenarioClock, Math.floor(Math.max(listenSince, Date.now()) / 1000) + 1);
  await poll('clock reaches the first full second after listening approval', () => Date.now() >= firstListeningSecond * 1000);
  await advanceScenarioTo(firstListeningSecond);
  const shortText = 'Synthetic message before retention approval';
  await controlCall({ op: 'inbound', account: accountId, peer: 'sim_mei', body: shortText });
  const shortMessage = await poll('native history before retention approval', async () => (await tool('wechat_search_messages', {
    chatId: 'sim_mei', keyword: shortText,
  })).items.find(item => item.body === shortText));
  const shortCopy = await poll('short-term listening copy', async () => {
    await hub.wechatAccounts.primary.pollOnce();
    return hub.wechatAccounts.primary.vault.savedMessage(shortMessage.id, Date.now());
  });
  assert.ok(shortCopy.received >= listenSince);
  assert.equal(shortCopy.retained, false);
  const updates = await web(liveView, { headers: { Cookie: sid } });
  assert.match(updates.headers.get('content-type'), /text\/event-stream/);
  const stream = updates.body.getReader();
  const decoder = new TextDecoder();
  try {
    let received = '';
    let record;
    while (!record) {
      const chunk = await stream.read();
      assert.equal(chunk.done, false, 'The dashboard stream did not report the native test message');
      received += decoder.decode(chunk.value, { stream: true });
      record = received.split('\n\n').slice(0, -1).flatMap(frame => /^data: (.*)$/m.exec(frame)?.[1] ?? [])
        .map(data => JSON.parse(data)).find(item => item.chatId === 'sim_mei' && item.description === '收到已授权监听的消息');
    }
    assert.equal(received.includes(shortText), false);
    assert.equal(received.includes(shortMessage.id), false);
    assert.match(record.time, /.+/);
  } finally { await stream.cancel(); }
  await form(manage + '/policy', sid, { ...listener, retain: 'on' });
  assert.deepEqual((await tool('wechat_get_messages', { chatId: 'sim_mei', source: 'retained' })).items, []);
  const retainSince = Date.parse((await tool('wechat_get_listening_rules')).items.find(item => item.chatId === 'sim_mei')?.retainSince);
  assert.ok(Number.isFinite(retainSince));

  const sample = 'Synthetic message through the Rust projection';
  // The simulator timestamps inbound messages with a fixed, second-resolution clock.
  const firstAuthorizedSecond = Math.max(scenarioClock, Math.floor(retainSince / 1000) + 1);
  await poll('clock reaches the first full second after archive approval', () => Date.now() >= firstAuthorizedSecond * 1000);
  await advanceScenarioTo(firstAuthorizedSecond);
  const messageApi = hub.wechatAccounts.primary.api;
  const normalRead = messageApi.json.bind(messageApi);
  let failedPath;
  messageApi.json = (path, options) => {
    if (!failedPath && /^\/messages\/[^/]+$/.test(path)) {
      failedPath = path;
      return Promise.reject(new WxApiError(503, 'temporary_projection_error'));
    }
    return normalRead(path, options);
  };
  await controlCall({ op: 'inbound', account: accountId, peer: 'sim_mei', body: sample });
  const matched = await poll('MCP history search', async () => (await tool('wechat_search_messages', {
    chatId: 'sim_mei', keyword: sample,
  })).items.find(item => item.body === sample));
  assert.ok(Date.parse(matched.createdAt) > retainSince, 'The simulated message must arrive after the recorded archive approval');
  const sourceEvent = await poll('native message event', async () => {
    const page = await (await nativeCall(primary + '/events?newest=true&limit=30')).json();
    return page.items.find(item => item.kind === 'message.committed' && item.data.messageId === matched.id);
  });
  assert.equal(sourceEvent.data.origin, 'live');
  assert.equal(sourceEvent.data.direction, 'incoming');
  assert.ok(Date.parse(sourceEvent.createdAt) > retainSince, 'The native event must also arrive after archive approval');
  await poll('temporary lookup failure queues the authorized reference', async () => {
    await hub.wechatAccounts.primary.pollOnce();
    return failedPath && (await tool('wechat_get_connection_status')).pendingMessageReads === 1;
  });
  assert.equal(failedPath, '/messages/' + encodeURIComponent(matched.id));
  assert.equal(hub.wechatAccounts.primary.vault.savedMessage(matched.id, Date.now()), undefined);
  await poll('the queued reference is read through the genuine native API', async () => {
    await hub.wechatAccounts.primary.pollOnce();
    return (await tool('wechat_list_events')).items.some(event => event.messageId === matched.id);
  });
  assert.equal((await tool('wechat_get_connection_status')).pendingMessageReads, 0);
  const archive = await tool('wechat_search_messages', { source: 'retained', chatId: 'sim_mei', keyword: sample });
  assert.equal(archive.scope, 'retained_wechat_archive');
  assert.deepEqual(archive.items.map(item => item.id), [matched.id]);
  const retention = await tool('wechat_get_retention_status');
  assert.equal(retention.archivePolicy, 'new_messages_after_consent');
  assert.equal(retention.nativeAutoDownloadMaxBytes, 0);
  assert.equal(retention.retainedMessages, 1);
  const nativeUnread = await (await nativeCall(primary + '/threads?limit=200', { token: scoped })).json();
  const pagedUnread = await tool('wechat_list_unread', { limit: 1, includeTotal: true });
  assert.equal(pagedUnread.totals.catalogueExhausted, true);
  assert.equal(pagedUnread.coverage.partial, nativeUnread.coverage.partial);
  assert.equal(pagedUnread.totals.knownUnreadMessages,
    nativeUnread.items.reduce((sum, row) => sum + (row.unreadCount ?? 0), 0));
  assert.ok(pagedUnread.totals.knownUnreadMessages >= 1);
  assert.equal(pagedUnread.totals.complete, !nativeUnread.coverage.partial && nativeUnread.items.every(row => row.unreadCount !== null));
  console.log('Verified paged unread totals against the native snapshot and profile coverage.');
  const nativeThread = await (await nativeCall(primary + '/threads/sim_mei', { token: scoped })).json();
  const exactUnread = await tool('wechat_list_unread', { chatId: 'sim_mei' });
  assert.equal(exactUnread.unreadCount, nativeThread.unreadCount);
  assert.equal(exactUnread.perMessageStatusAvailable, false);
  const latest = (await tool('wechat_list_chats')).items.find(item => item.id === 'sim_mei')?.lastMessage;
  assert.equal(latest?.id, matched.id);
  assert.equal(latest.text, undefined);
  const allowedPreview = (await tool('wechat_list_chats', { includePreview: true })).items.find(item => item.id === 'sim_mei')?.lastMessage;
  assert.equal(allowedPreview?.id, matched.id);
  assert.equal(allowedPreview.text, nativeThread.lastMessage.text);

  async function runNativeOperation(label, path, options = {}) {
    const started = await (await nativeCall(path, { method: 'POST', status: 202, ...options })).json();
    await poll(label, async () => {
      const op = await (await nativeCall(primary + '/operations/' + encodeURIComponent(started.id))).json();
      assert.ok(['queued', 'running', 'succeeded'].includes(op.state), label + ': ' + op.state);
      return op.state === 'succeeded';
    });
  }
  const groupName = 'Synthetic Rust acceptance group';
  await runNativeOperation('create synthetic group', primary + '/groups', {
    body: { members: ['sim_mei', 'sim_daniel'], name: groupName }, headers: { 'Idempotency-Key': 'synthetic-group-readback' },
  });
  const group = await poll('native group discovery', async () => (await tool('wechat_list_groups'))
    .items.find(item => item.displayName === groupName));
  assert.match(group.id, /^simroom_[a-f0-9]+@chatroom$/);
  const matchingGroups = await tool('wechat_list_groups', { query: groupName, limit: 1 });
  assert.deepEqual(matchingGroups.items.map(item => item.id), [group.id]);
  assert.ok(Object.keys(matchingGroups).every(key => ['items', 'nextCursor', 'coverage'].includes(key)));
  if (matchingGroups.coverage) assert.deepEqual(Object.keys(matchingGroups.coverage), ['partial']);
  assert.equal(Object.hasOwn(matchingGroups.items[0], 'version'), false);
  const missingContact = await callTool({ name: 'wechat_get_contact', arguments: { contactId: 'no-such-synthetic-contact' } });
  assert.equal(missingContact.isError, true);
  assert.deepEqual(missingContact.structuredContent, JSON.parse(missingContact.content[0].text));
  assert.equal(missingContact.structuredContent.error, 'not_found');
  const groupPath = primary + '/groups/' + encodeURIComponent(group.id);
  const announcement = 'Synthetic group announcement for readback';
  // Seed the scenario database inside this run's disposable directory, then exercise the normal Rust refresh.
  // Keep this connection open across the fixture writes to share the live WAL view with the simulator.
  scenarioDatabase = new Database(join(root, 'native', 'upstream.sqlite'), { fileMustExist: true, timeout: 3000 });
  assert.equal(scenarioDatabase.prepare('UPDATE groups SET announcement = ? WHERE account = ? AND room = ?')
    .run(announcement, accountId, group.id).changes, 1);
  await runNativeOperation('refresh synthetic group announcement', groupPath + '/refresh');
  await runNativeOperation('refresh synthetic group roster', groupPath + '/members/refresh');
  assert.equal((await tool('wechat_get_group_details', { groupId: group.id })).announcement, announcement);
  const roster = await tool('wechat_list_group_members', { groupId: group.id, limit: 1 });
  assert.equal(roster.items.length, 1);
  assert.ok(roster.nextCursor);
  const nextRoster = await tool('wechat_list_group_members', { groupId: group.id, limit: 1, cursor: roster.nextCursor });
  assert.equal(nextRoster.items.length, 1);
  assert.notEqual(nextRoster.items[0].id, roster.items[0].id);
  const mei = await tool('wechat_list_group_members', { groupId: group.id, query: 'Mei' });
  assert.deepEqual(mei.items.map(item => item.id), ['sim_mei']);

  const policy = { ...owner, view: field(await getDashboard(), 'view') };
  const findPolicy = (data) => web(manage + '/policy', {
    headers: { Origin: origin, Cookie: sid }, body: new URLSearchParams({ ...policy, ...data }),
  });
  const groupResult = await (await findPolicy({ action: 'find', catalog: 'groups', query: groupName })).text();
  assert.equal(field(groupResult, 'chatId'), group.id);
  assert.ok(groupResult.includes(groupName));
  assert.equal(groupResult.includes(announcement), false);
  const contactResult = await (await findPolicy({ action: 'find', catalog: 'contacts', query: 'sim_mei' })).text();
  assert.equal(field(contactResult, 'chatId'), 'sim_mei');
  const groupReview = await (await findPolicy({ action: 'review', catalog: 'groups', chatId: group.id })).text();
  assert.equal(field(groupReview, 'chatId'), group.id);
  assert.equal(field(groupReview, 'ruleStamp'), 'none');
  assert.doesNotMatch(groupReview, /checked|Synthetic group announcement for readback/);
  assert.equal(hub.wechatAccounts.primary.vault.rule(group.id), undefined);
  await form(manage + '/policy', sid, { ...owner, chatId: group.id, listen: 'on' });
  assert.equal(hub.wechatAccounts.primary.vault.rule(group.id)?.listen, true);
  const teacherId = mei.items[0].id;
  const teacherNotice = '合成班级通知：明天带练习册，复习第三页。';
  await controlCall({ op: 'inbound', account: accountId, peer: group.id, sender: teacherId, body: teacherNotice });
  await controlCall({ op: 'inbound', account: accountId, peer: group.id, sender: 'sim_daniel', body: '合成同学留言，不属于老师通知。' });
  const teacherDirect = '合成私聊留言，不属于班群通知。';
  await controlCall({ op: 'inbound', account: accountId, peer: teacherId, body: teacherDirect });
  const savedTeacherDirect = await poll('archive the separately approved synthetic direct message', async () => {
    await hub.wechatAccounts.primary.pollOnce();
    return (await tool('wechat_search_messages', { source: 'retained', chatId: teacherId, keyword: teacherDirect })).items[0];
  });
  assert.match(shortMessage.serverId, /^[1-9][0-9]{0,19}$/);
  const recallXml = `<sysmsg type='revokemsg'><revokemsg><session>sim_mei</session><msgid>12</msgid><newmsgid>${shortMessage.serverId}</newmsgid><replacemsg><![CDATA[Synthetic recall notice]]></replacemsg><revoketime>0</revoketime></revokemsg></sysmsg>`;
  await controlCall({ op: 'inbound', account: accountId, peer: 'sim_mei', body: recallXml, notify: false });
  markSyntheticMessageType(scenarioDatabase, accountId, recallXml, 10_002);
  await controlCall({ op: 'notify', account: accountId });
  const nativeRecall = await poll('native recall event for the synthetic receipt', async () => {
    const page = await (await nativeCall(primary + '/events?newest=true&limit=50')).json();
    return page.items.find(item => item.kind === 'message.recalled' && item.data.serverId === shortMessage.serverId);
  });
  assert.equal(nativeRecall.data.threadId, 'sim_mei');
  assert.equal(nativeRecall.data.messageId, shortMessage.id);
  const recallVault = hub.wechatAccounts.primary.vault;
  await poll('gateway advances past the native recall event', async () => {
    await hub.wechatAccounts.primary.pollOnce();
    return BigInt(recallVault.getMeta('eventCursor') ?? '0') >= BigInt(nativeRecall.cursor);
  });
  const recallResult = await tool('wechat_get_messages', { chatId: 'sim_mei', source: 'recalled' });
  assert.equal(recallResult.scope, 'recalled_wechat_copy');
  const recalledMessage = recallResult.items.find(item => item.id === shortMessage.id);
  assert.ok(recalledMessage, 'The gateway must return the original captured under active listening consent');
  const masked = await (await nativeCall(primary + '/messages/' + encodeURIComponent(shortMessage.id))).json();
  assert.ok(masked.recall?.observedAt);
  assert.notEqual(masked.body, shortText);
  assert.equal(recalledMessage.body, shortText);
  assert.ok(!recalledMessage.content.media);
  const webhookMessage = await poll('signed webhook for the native synthetic inbound message', () =>
    webhookReceipts.find(item => item.name === subscriptionSelectors[0].name && item.data.messageId === shortMessage.id));
  assert.deepEqual(webhookMessage.data, { chatId: 'sim_mei', messageId: shortMessage.id });
  const webhookRecall = await poll('signed webhook for the native synthetic recall', () =>
    webhookReceipts.find(item => item.name === subscriptionSelectors[1].name));
  assert.deepEqual(webhookRecall.data, { chatId: 'sim_mei', originalAvailable: true });
  const webhookStatus = await poll('signed webhook for the initial native connection state', () =>
    webhookReceipts.find(item => item.name === subscriptionSelectors[2].name));
  assert.deepEqual(webhookStatus.data, { state: 'online', initial: true });
  for (const selector of subscriptionSelectors) assert.deepEqual(await subscriptionRpc('events/unsubscribe', selector), {});
  assert.equal(hub.wechatAccounts.primary.vault.webhookSubscriptions().length, 0);
  console.log('Signed MCP Events delivered the verified native message and recall metadata and initial connection state to the isolated receiver.');
  const recallPage = manage + '?recalls=1&view=' + field(await getDashboard(), 'view');
  const recallResponse = await web(recallPage, { headers: { Cookie: sid } });
  assert.match(recallResponse.headers.get('cache-control'), /no-store/);
  assert.ok((await recallResponse.text()).includes(shortText));
  console.log('Read the authorized original after the unchanged Rust client reported a synthetic message recall.');
  const { date, timeZone } = resolveMessageDay('today', 'Asia/Shanghai', scenarioClock * 1000);
  const noticeFilters = { chatId: group.id, senderId: teacherId, date, timeZone };
  const draftClient = (await authorize(resource, 'wechat:read', draftRecovery, 'https://chatgpt.com/connector_platform_oauth_redirect')).client;
  if (existsSync('/usr/bin/ffmpeg')) {
    const chatId = 'filehelper';
    assert.ok(!(await tool('wechat_get_listening_rules')).items.some(rule => rule.chatId === chatId && rule.listen));
    await controlCall({ op: 'receive_media', account: accountId, peer: chatId, kind: 'sticker' });
    const message = await poll('first incoming sticker without listening', async () => (await tool('wechat_get_messages', { chatId }))
      .items.find(item => item.type === 47));
    const input = { chatId, messageId: message.id };
    const listed = await tool('wechat_get_media', input, draftClient);
    const asset = listed.assets.find(item => item.kind === 'sticker' && item.variant === 'original');
    assert.equal(asset?.downloadAvailability, 'owner_approval_required');
    assert.equal(asset.cacheStatus, 'downloadable');
    const beforeApproval = await callTool({ name: 'wechat_get_media_batch', arguments: { messages: [input] } });
    const [{ selected }] = beforeApproval.structuredContent.items;
    assert.equal(selected.id, asset.id);
    assert.equal(selected.downloadAvailability, 'owner_approval_required');
    assert.equal(selected.recovery, 'open_approval_page');
    assert.equal(beforeApproval.content.some(part => part.type === 'image'), false);
    console.log('The batch selects the uncached native type 47 asset and reports its approval requirement without delivering animation frames.');
    const card = await callTool({ name: 'wechat_prepare_chat_attachment',
      arguments: { ...input, assetId: asset.id, downloadIfNeeded: true } }, draftClient);
    assert.equal(card.structuredContent.pendingStickerCount, 1);
    const claim = () => callTool({ name: 'wechat_claim_chat_attachment', arguments: { ticket: card._meta.ticket } }, draftClient);
    assert.equal((await claim()).structuredContent.error, 'owner_confirmation_required');
    const browser = await tool('wechat_get_media', { ...input, assetId: asset.id, downloadLink: true });
    assert.equal(browser.state, 'awaiting_approval');
    const browserUrl = new URL(browser.downloadUrl);
    assert.equal(browserUrl.origin, origin);
    const browserPath = browserUrl.pathname + browserUrl.search;
    const browserReview = await (await web(browserPath, { headers: { Cookie: sid } })).text();
    assert.match(browserReview, /只批准这条消息中的这一份附件/);
    const before = await tool('wechat_get_media', input);
    const beforeAsset = before.assets.find(item => item.id === asset.id);
    assert.equal(beforeAsset.cacheStatus, 'downloadable');
    assert.equal(beforeAsset.jobId, undefined);
    const approveBrowser = { ...ownerFields(browserReview), decision: 'download_original' };
    // Fill the isolated gateway window shortly before it resets, then let the native client handle the real transfer.
    const quotaWindow = Date.now() - 52_000;
    for (const _ of [1, 2, 3, 4]) assert.equal(hub.state.allowRequest('media-download:' + accountId, 4, 60_000, quotaWindow), true);
    await form(browserPath, sid, approveBrowser);
    const collect = (status) => web(browserPath, { status, headers: { Cookie: sid, Origin: origin },
      body: new URLSearchParams(approveBrowser) });
    const limited = await collect(429);
    const retryAfter = Number(limited.headers.get('retry-after'));
    assert.ok(Number.isInteger(retryAfter) && retryAfter > 0 && retryAfter <= 8);
    await limited.body.cancel();
    const duringLimit = (await tool('wechat_get_media', input)).assets.find(item => item.id === asset.id);
    assert.equal(duringLimit.cacheStatus, 'downloadable');
    assert.equal(duringLimit.jobId, undefined);
    await delay(retryAfter * 1000);
    const downloaded = await poll('browser approval completes the native type 47 download', async () => {
      const response = await collect([200, 202]);
      if (response.status === 200) return Buffer.from(await response.arrayBuffer());
      await response.body.cancel();
    });
    assert.match(downloaded.toString('ascii', 0, 6), /^GIF8[79]a$/);
    const { assets } = await tool('wechat_get_media', input);
    const cached = assets.find(item => item.id === asset.id);
    assert.equal(cached.byteLength, downloaded.length);
    assert.equal(cached.cacheStatus, 'cached');
    const nativeSticker = await nativeCall(primary + '/media/' + encodeURIComponent(asset.id) + '/content');
    assert.deepEqual(Buffer.from(await nativeSticker.arrayBuffer()), downloaded);
    await collect(404);
    console.log('The original browser approval resumed after the gateway limit reset and returned the native type 47 GIF byte for byte only once.');
    const url = new URL(card._meta.approvalUrl);
    const path = url.pathname + url.search;
    const review = await (await web(path, { headers: { Cookie: sid } })).text();
    assert.match(review, /只批准这条消息中的这一份附件/);
    await form(path, sid, { csrf: field(review, 'csrf'), account: field(review, 'account'), decision: 'share_chatgpt' });
    const released = await poll('one-time native sticker download', async () => {
      const result = await claim();
      assert.ok(!result.isError, JSON.stringify(result.structuredContent));
      return result.structuredContent.state === 'ready' && result;
    });
    const [file] = released._meta.files;
    assert.equal(file.mimeType, 'image/gif');
    assert.equal(file.pendingSticker, true);
    assert.ok(file.sticker.frameCount >= 2 && file.sticker.durationMilliseconds > 0);
    assert.ok(file.sticker.frames.every(frame => frame.base64.startsWith('/9j/')));
    assert.deepEqual(file.sticker.frames.map(frame => frame.atMilliseconds),
      file.sticker.frames.map(frame => frame.atMilliseconds).sort((a, b) => a - b));
    assert.equal((await claim()).structuredContent.error, 'download_unavailable');
    assert.ok(!(await tool('wechat_get_listening_rules')).items.some(rule => rule.chatId === chatId && rule.listen));
    console.log('A one-time approval resolved a native type 47 GIF into timed JPEGs without granting listening.');

    const malformed = '<msg><emoji cdnurl="https://snsvideo.c2c.wechat.com/agentwechat-simulator/synthetic-absent"/></msg>';
    await controlCall({ op: 'inbound', account: accountId, peer: chatId, body: malformed, notify: false });
    const malformedId = markSyntheticMessageType(scenarioDatabase, accountId, malformed, 47);
    await controlCall({ op: 'notify', account: accountId });
    const broken = await poll('incoming sticker missing native size information', async () => (await tool('wechat_get_messages', { chatId }))
      .items.find(item => item.type === 47 && item.serverId === malformedId));
    const failure = await tool('wechat_get_media_batch', { messages: [{ chatId, messageId: broken.id }] }, draftClient);
    assert.equal(failure.items[0].error, 'media_metadata_invalid');
    assert.equal(failure.items[0].nativeReason, 'media_metadata_invalid');
    console.log('Native malformed type 47 metadata retained its exact per-message error in the MCP batch.');

    if (stickerSourcePolicy) await verifyStickerSourcePolicy(draftClient, () => controlCall({ op: 'notify', account: accountId }));
  }
  async function readIncomingMedia(kind, type, variant, mimeType) {
    const chatId = group.id;
    await controlCall({ op: 'receive_media', account: accountId, peer: chatId, sender: teacherId, kind });
    const message = await poll('receive synthetic teacher ' + kind, async () => (await tool('wechat_search_messages', noticeFilters))
      .items.find(item => item.direction === 'incoming' && item.type === type));
    const input = { chatId, messageId: message.id };
    const initial = await tool('wechat_get_media', input);
    const asset = initial.assets.find(item => item.kind === kind && item.variant === variant);
    assert.ok(asset, 'Missing synthetic ' + kind + ' asset');
    assert.equal(asset.autoDownloadAllowed, kind === 'voice');
    if (kind === 'file') {
      assert.notEqual(asset.state, 'available');
      const beforeTransfer = await callTool({ name: 'wechat_get_media', arguments: { ...input, assetId: asset.id, downloadLink: true } });
      assert.equal(beforeTransfer.isError, true);
      assert.equal(JSON.parse(beforeTransfer.content[0].text).error, 'media_not_cached');
    }
    let approvedAttachment;
    if (kind === 'video') {
      // The simulator shares image bytes across variants, so thumbnail caching can also resolve an image original.
      // The video fixture has a separate JPEG thumbnail and needs a real transfer for its MP4 bytes.
      assert.equal(asset.state, 'pending');
      assert.ok(asset.advertisedByteLength);
      const selection = { ...input, assetId: asset.id, downloadIfNeeded: true };
      const card = await draftClient.callTool({ name: 'wechat_prepare_chat_attachment', arguments: selection });
      assert.equal(card.structuredContent.state, 'awaiting_approval');
      assert.equal(card.structuredContent.downloadCount, 1);
      const url = new URL(card._meta.approvalUrl);
      assert.equal(url.origin, origin);
      const approvalPath = url.pathname + url.search;
      const claim = () => draftClient.callTool({ name: 'wechat_claim_chat_attachment', arguments: { ticket: card._meta.ticket } });
      assert.equal((await claim()).structuredContent.error, 'owner_confirmation_required');
      const nativeAsset = async () => (await (await nativeCall(primary + '/messages/' + encodeURIComponent(message.id) + '/media')).json())
        .items.find(item => item.id === asset.id);
      const before = await nativeAsset();
      assert.equal(before.state, 'pending');
      assert.equal(before.jobId ?? null, null);
      const review = await (await web(approvalPath, { headers: { Cookie: sid } })).text();
      assert.match(review, /批准所选附件的下载和分享/);
      assert.ok(review.includes(asset.id));
      await form(approvalPath, sid, { csrf: field(review, 'csrf'), account: field(review, 'account'), decision: 'share_chatgpt' });
      approvedAttachment = await poll('same-card native download and share', async () => {
        const result = await claim();
        assert.ok(!result.isError, JSON.stringify(result.structuredContent));
        return result.structuredContent.state === 'ready' && result;
      });
      const after = await nativeAsset();
      assert.equal(after.state, 'available');
      assert.match(after.jobId, /^job_[a-f0-9-]{36}$/);
      const job = await (await nativeCall(primary + '/jobs/' + encodeURIComponent(after.jobId))).json();
      assert.equal(job.assetId, asset.id);
      assert.equal(job.state, 'available');
      assert.equal(approvedAttachment.structuredContent.mimeType, mimeType);
      assert.equal((await claim()).structuredContent.error, 'download_unavailable');
      console.log('One owner approval downloaded the exact uncached native ' + kind + ' and enabled a single private claim.');
    } else if (asset.state !== 'available') {
      const throughMcp = kind === 'file' || kind === 'image';
      let job;
      if (kind === 'file') {
        const api = hub.wechatAccounts.primary.api;
        const json = api.json;
        const pathPrefix = '/messages/' + encodeURIComponent(message.id);
        const scope = MediaWork.prototype.scope;
        let joined = 0;
        let bothJoined;
        const both = new Promise(resolve => { bothJoined = resolve; });
        MediaWork.prototype.scope = function (binding) {
          const run = scope.call(this, binding);
          return (operation, signal, worker) => {
            const result = run(operation, signal, worker);
            if (operation[0] === 'submit-download' && binding.includes(asset.id) && ++joined === 2) bothJoined();
            return result;
          };
        };
        let posts = 0;
        let lookups = 0;
        api.json = async function (path, options) {
          if (path === pathPrefix + '/media') lookups++;
          const result = await json.call(this, path, options);
          if (path === pathPrefix + '/media-transfers' && options?.body?.assetId === asset.id) {
            posts++;
            await both;
            throw new Error('Isolated test suppressed the accepted native download receipt');
          }
          return result;
        };
        try {
          const request = () => tool('wechat_request_media_download', { ...input, assetId: asset.id });
          const outcomes = await Promise.all([request(), request()]);
          job = outcomes.find(outcome => outcome.jobId);
          assert.ok(job, 'Expected the accepted native download id after losing its POST receipt');
          assert.ok(outcomes.every(outcome => outcome.jobId === job.jobId || outcome.cacheStatus === 'cached'));
          assert.equal(posts, 1);
          assert.equal(lookups, 2, 'Only the first native lookup and one receipt recovery lookup should run');
          const actual = await (await nativeCall(primary + '/jobs/' + encodeURIComponent(job.jobId))).json();
          assert.equal(actual.id, job.jobId);
          assert.equal(actual.assetId, asset.id);
          console.log('Two isolated MCP requests shared a native metadata lookup and transfer, then recovered the accepted job once after a dropped reply.');
        } finally {
          api.json = json;
          MediaWork.prototype.scope = scope;
        }
      } else if (throughMcp) {
        job = await tool('wechat_request_media_download', { ...input, assetId: asset.id });
      } else {
        job = await (await nativeCall(primary + '/messages/' + encodeURIComponent(message.id) + '/media-transfers', {
          body: { messageId: message.id, assetId: asset.id, quality: variant }, status: 202,
        })).json();
      }
      const jobId = throughMcp ? job.jobId : job.id;
      if (!jobId) {
        // The original image can become cached between listing it and requesting a download.
        assert.ok(kind === 'image' && job.cacheStatus === 'cached' && job.id === asset.id,
          kind + ' download must identify a job or a verified cached image: ' + (job.cacheStatus ?? job.state));
      }
      const progress = (await tool('wechat_get_media_batch', { messages: [{ ...input, assetId: asset.id }], includeContent: false }))
        .items[0].assets.find(item => item.id === asset.id);
      assert.ok(['downloading', 'cache_unverified', 'cached'].includes(progress.cacheStatus), kind + ' MCP cache: ' + progress.cacheStatus);
      if (!jobId) assert.equal(progress.cacheStatus, 'cached');
      else {
        if (progress.cacheStatus !== 'cached') assert.equal(progress.jobId, jobId);
        await poll('cache synthetic ' + kind + ' with the native client', async () => {
          const status = await (await nativeCall(primary + '/jobs/' + encodeURIComponent(jobId))).json();
          assert.ok(['queued', 'running', 'available'].includes(status.state), kind + ' cache: ' + (status.reason ?? status.state));
          return status.state === 'available';
        });
      }
    }
    const content = await tool('wechat_get_media', { ...input, assetId: asset.id, includeContent: true });
    assert.equal(content.mimeType, mimeType);
    const bytes = Buffer.from(content.base64, 'base64');
    assert.ok(bytes.length > 0);
    assert.equal(bytes.length, content.byteLength);
    if (approvedAttachment && kind === 'image') assert.deepEqual(Buffer.from(approvedAttachment._meta.image, 'base64'), bytes);
    if (approvedAttachment && kind === 'video') assert.ok(approvedAttachment._meta.files[0].video.frames.length > 0);
    return { bytes, selection: { ...input, assetId: asset.id } };
  }
  const photo = await readIncomingMedia('image', 3, 'original', 'image/png');
  const note = await readIncomingMedia('file', 49, 'original', 'text/plain');
  assert.equal(note.bytes.toString('utf8'), 'A file from the local AgentWechat simulator.\n');
  const voice = await readIncomingMedia('voice', 34, 'normal', 'audio/wav');
  assert.equal(voice.bytes.toString('ascii', 8, 12), 'WAVE');
  const voiceAssets = (await tool('wechat_get_media', { chatId: voice.selection.chatId, messageId: voice.selection.messageId })).assets;
  assert.equal(voiceAssets.find(asset => asset.variant === 'encoded')?.playback?.assetId, voice.selection.assetId);
  assert.equal(voiceAssets.find(asset => asset.variant === 'encoded')?.playback?.cacheStatus, 'cached');
  const video = await readIncomingMedia('video', 43, 'normal', 'video/mp4');
  assert.equal(video.bytes.toString('ascii', 4, 8), 'ftyp');
  const sticker = await readIncomingMedia('sticker', 47, 'original', 'image/gif');
  assert.match(sticker.bytes.toString('ascii', 0, 6), /^GIF8[79]a$/);
  if (existsSync('/usr/bin/ffmpeg')) {
    const sampled = await callTool({ name: 'wechat_get_media', arguments: { ...sticker.selection, includeContent: true,
      output: 'multimodal', stickerFrames: true } });
    assert.equal(sampled.structuredContent.visualSource, 'original');
    assert.equal(sampled.structuredContent.stickerAnimation.state, 'ready');
    const frames = sampled.structuredContent.stickerAnimation.frames;
    assert.deepEqual(frames.map(frame => [frame.frameNumber, frame.atMilliseconds]), [[1, 0], [2, 500]]);
    assert.ok(frames.every(frame => {
      const block = sampled.content[frame.contentIndex];
      return block.type === 'image' && block.mimeType === 'image/jpeg' && block.data.startsWith('/9j/');
    }));
    console.log('Read timed JPEG sticker frames from a verified original in the native WeChat cache.');
  }
  const lessons = [];
  let noticeCursor;
  for (let pageNumber = 0; pageNumber < 6; pageNumber++) {
    const page = await tool('wechat_search_messages', { ...noticeFilters, limit: 2, ...(noticeCursor ? { cursor: noticeCursor } : {}) });
    assert.deepEqual(page.day, { date, timeZone });
    lessons.push(...page.items);
    noticeCursor = page.nextCursor;
    if (!noticeCursor) break;
  }
  assert.equal(noticeCursor, null);
  assert.equal(lessons.length, 6);
  assert.ok(lessons.every(message => message.threadId === group.id && message.senderId === teacherId));
  assert.equal(lessons.find(message => message.content.kind === 'text')?.body, teacherNotice);
  const selectedKinds = await tool('wechat_search_messages', { ...noticeFilters, kinds: ['voice', 'file'] });
  assert.deepEqual(selectedKinds.kinds, ['file', 'voice']);
  assert.deepEqual(selectedKinds.items.map(message => message.id).sort(), [note.selection.messageId, voice.selection.messageId].sort());
  for (const { selection } of [photo, note, voice, video, sticker]) {
    assert.deepEqual(lessons.find(message => message.id === selection.messageId)?.content.media,
      { chatId: group.id, messageId: selection.messageId });
  }
  const context = await callTool({ name: 'wechat_get_messages', arguments: { chatId: group.id, date, timeZone,
    limit: 10, mediaContext: { maxMedia: 8, transcribe: false } } });
  assert.ok(!context.isError);
  assert.equal(context.structuredContent.pageOrder, 'oldest_first');
  const coverage = context.structuredContent.mediaContext;
  const contextItem = selection => coverage.items.find(item => item.messageId === selection.messageId);
  assert.match(contextItem(note.selection).selected.analysis.text, /local AgentWechat simulator/);
  assert.equal(context.content[contextItem(photo.selection).contentIndexes[0]].type, 'image');
  assert.equal(context.content[contextItem(voice.selection).contentIndexes[0]].type, 'audio');
  assert.ok(coverage.withText >= 1 && coverage.withMediaBlocks >= 2);
  assert.ok([note, photo, voice].every(({ selection }) => !coverage.unreadMessageIds.includes(selection.messageId)));
  console.log('Read one native conversation page with separate original media and extracted-text coverage.');
  const forwardedXml = await readFile(new URL('./wechat-forwarded-sample.xml', import.meta.url), 'utf8');
  await controlCall({ op: 'inbound', account: accountId, peer: group.id, sender: teacherId, body: forwardedXml, notify: false });
  markSyntheticMessageType(scenarioDatabase, accountId, forwardedXml);
  await controlCall({ op: 'notify', account: accountId });
  const projected = await poll('Rust projected a native subtype 19 forwarded history', async () => {
    const result = await tool('wechat_search_messages', { ...noticeFilters, kinds: ['forwarded'] });
    return result.items.find(item => item.type === 49 && item.appMessageType === 19);
  });
  const expectedSummary = (await readFile(new URL('./wechat-forwarded-sample.txt', import.meta.url), 'utf8')).replaceAll('\r\n', '\n').trimEnd();
  assert.equal(projected.body, expectedSummary);
  assert.equal(projected.content.forwarded.entries[0].entries[1].attachment.reason, 'native_summary_no_asset_id');
  assert.equal(projected.content.forwarded.entries[1].entries[0].reason, 'native_nested_unavailable');
  const forwardedSelection = { chatId: group.id, messageId: projected.id };
  const forwardHead = await tool('wechat_get_forwarded_messages', { ...forwardedSelection, limit: 3 });
  const forwardTail = await tool('wechat_get_forwarded_messages', { ...forwardedSelection, cursor: forwardHead.nextCursor });
  assert.equal(forwardHead.totalPositions, 8);
  assert.equal(forwardTail.items[0].parentPosition, 1);
  assert.equal(forwardTail.items[2].reason, 'native_nested_unavailable');
  assert.equal(forwardTail.items.at(-1).text, '交到讲台');
  assert.equal(forwardTail.nextCursor, null);
  const nativeForwardMedia = await nativeCall(primary + '/messages/' + encodeURIComponent(projected.id) + '/media', { token: scoped, status: 409 });
  assert.equal((await nativeForwardMedia.json()).error.code, 'unsupported_application_media');
  assert.deepEqual(await tool('wechat_get_media', forwardedSelection), { messageId: projected.id, assets: [],
    embeddedMediaAvailable: false, embeddedMediaReason: 'native_summary_no_asset_id' });
  assert.deepEqual((await tool('wechat_get_media_batch', { messages: [forwardedSelection] })).items, [{ ...forwardedSelection, assets: [],
    embeddedMediaAvailable: false, embeddedMediaReason: 'native_summary_no_asset_id' }]);
  console.log('Read a paginated subtype 19 summary through the unchanged Rust hub without embedded asset identifiers.');
  const specialMessages = [
    [49, '<msg><appmsg><type>87</type><announcement><![CDATA[<p>private_editor_markup</p>]]></announcement><textannouncement>合成群公告：带蓝色练习册。</textannouncement></appmsg></msg>'],
    [49, '<msg><appmsg><type>74</type><title>合成练习册.pdf</title><appattach><fileuploadtoken>private_upload_hint</fileuploadtoken></appattach></appmsg></msg>'],
    [49, '<msg><appmsg><type>17</type><title>合成位置共享</title></appmsg></msg>'],
    [48, '<msg><location x="12.5" y="-45.25" poiname="合成集合点" label="合成地址"/></msg>'],
  ];
  for (const [type, xml] of specialMessages) {
    await controlCall({ op: 'inbound', account: accountId, peer: group.id, sender: teacherId, body: xml, notify: false });
    markSyntheticMessageType(scenarioDatabase, accountId, xml, type);
  }
  await controlCall({ op: 'notify', account: accountId });
  const specialResults = await poll('native announcement and file notices plus static and sharing locations', async () => {
    const { items } = await tool('wechat_search_messages', { ...noticeFilters, kinds: ['announcement', 'file_upload_notice', 'location'] });
    return items.length === specialMessages.length && items;
  });
  const projectedNotice = kind => specialResults.find(item => item.content.notice?.kind === kind)?.content.notice;
  assert.deepEqual(projectedNotice('group_announcement'), { kind: 'group_announcement', text: '合成群公告：带蓝色练习册。' });
  assert.deepEqual(projectedNotice('file_upload'), { kind: 'file_upload', filename: '合成练习册.pdf', transferStatus: 'unconfirmed' });
  assert.deepEqual(projectedNotice('location_sharing'), { kind: 'location_sharing', title: '合成位置共享', liveLocationAvailable: false });
  const pin = specialResults.find(item => item.type === 48)?.content.location;
  assert.deepEqual([pin?.latitude, pin?.longitude, pin?.coordinateSystem], [12.5, -45.25, 'unknown']);
  assert.ok(specialResults.every(item => !item.content.media));
  assert.doesNotMatch(JSON.stringify(specialResults), /private_editor_markup|private_upload_hint/);
  console.log('Read native announcement and upload notices and distinguished static pins from live-sharing notices.');
  const localVideo = ['/usr/bin/ffprobe', '/usr/bin/ffmpeg'].every(path => existsSync(path));
  const noticeMedia = await callTool({ name: 'wechat_get_media_batch',
    arguments: { messages: [note.selection, voice.selection, { ...sticker.selection, stickerFrames: false }, photo.selection, video.selection] } });
  assert.ok(!noticeMedia.isError);
  assert.match(noticeMedia.structuredContent.items[0].selected.analysis.text, /local AgentWechat simulator/);
  assert.deepEqual(Buffer.from(noticeMedia.content[1].data, 'base64'), voice.bytes);
  assert.equal(noticeMedia.content[1].type, 'audio');
  assert.equal(noticeMedia.content[2].type, 'image');
  assert.equal(noticeMedia.content[2].mimeType, 'image/gif');
  assert.deepEqual(Buffer.from(noticeMedia.content[2].data, 'base64'), sticker.bytes);
  assert.ok(noticeMedia.structuredContent.items[2].selected.animationFrames > 1);
  assert.equal(noticeMedia.content[3].type, 'image');
  assert.equal(noticeMedia.content[3].mimeType, 'image/png');
  assert.deepEqual(Buffer.from(noticeMedia.content[3].data, 'base64'), photo.bytes);
  const videoResult = noticeMedia.structuredContent.items[4];
  if (localVideo) {
    assert.equal(videoResult.selected.analysis.durationSeconds, 1);
    assert.deepEqual(videoResult.selected.frameTimes, [0]);
    assert.deepEqual(videoResult.contentIndexes, [4]);
    assert.equal(noticeMedia.content[4].type, 'image');
    assert.equal(noticeMedia.content[4].mimeType, 'image/jpeg');
  }
  const noticeText = await callTool({ name: 'wechat_get_media_batch',
    arguments: { messages: [note.selection, voice.selection, photo.selection, video.selection], output: 'text', transcribe: true } });
  assert.ok(!noticeText.isError);
  assert.deepEqual(noticeText.content.map(part => part.type), ['text']);
  assert.match(noticeText.structuredContent.items[0].selected.analysis.text, /local AgentWechat simulator/);
  assert.equal(noticeText.structuredContent.items[1].selected.mimeType, 'audio/wav');
  assert.ok(noticeText.structuredContent.items.every(item => item.contentIndexes === undefined && item.selected.base64 === undefined));
  if (localVideo) {
    const parsedVideo = noticeText.structuredContent.items[3].selected.analysis;
    assert.equal(parsedVideo.subtitles.state, 'unavailable');
    assert.deepEqual(parsedVideo.frameOcr.map(frame => frame.atSeconds), [0]);
    assert.equal(parsedVideo.hasAudio, false);
    assert.deepEqual(parsedVideo.audioTranscript, { state: 'no_audio' });
    console.log('Verified native MP4 representative-frame and text-only routes.');
  }

  const submitApproval = approvalId => web(manage + '/send', { status: 303, timeout: 25_000,
    headers: { Origin: origin, Cookie: sid }, body: new URLSearchParams({ ...owner, draftId: approvalId, action: 'approve' }) });
  async function approveDraft(approvalId, name) {
    await submitApproval(approvalId);
    await poll(name + ' native receipt accepted', async () => {
      const receipt = await tool('wechat_get_send_status', { approvalId });
      assert.equal(receipt.state, 'done');
      const result = JSON.parse(receipt.result.content[0].text);
      assert.ok(!result.error || result.error === 'send_outcome_unknown', `${name}: ${result.error}`);
      return ['accepted', 'succeeded'].includes(result.state);
    });
  }
  async function approveSend(name, payload) {
    const approval = await tool(name, payload);
    assert.equal(approval.state, 'awaiting_owner_approval');
    await approveDraft(approval.approvalId, name);
    return approval;
  }
  await verifyLive(resource, {
    mode: 'text',
    authorize: async (url) => {
      const consent = await web(url.pathname + url.search);
      await poll('unused TOTP window for the live verifier', () => {
        const step = Math.floor(Date.now() / 30_000);
        return [step - 1, step, step + 1].some(value => !usedSteps.has(value));
      }, 35_000);
      const approved = await form('/oauth/authorize', cookie(consent, 'mcp_hub_consent'), {
        interaction: field(await consent.text(), 'interaction'), factor: 'totp', credential: nextCode(), action: 'approve', allow_send: 'yes',
      });
      const callback = new URL(approved.headers.get('location'));
      assert.equal(callback.hostname, '127.0.0.1');
      assert.equal((await fetch(callback, { signal: AbortSignal.timeout(5000) })).status, 200);
    },
    approve: async ({ management, approvalId, text }) => {
      assert.equal(management.href, origin + manage);
      const page = await web(manage, { headers: { Cookie: sid } });
      assert.ok((await page.text()).includes(text));
      await submitApproval(approvalId);
    },
  });
  await form(manage + '/policy', sid, { ...owner, chatId: 'sim_mei', listen: 'on', retain: 'on', send: 'on' });
  const contacts = await tool('wechat_search_contacts', { limit: 50 });
  const batchContact = contacts.items.find(item => item.id === 'sim_mei');
  assert.ok(batchContact);
  const batchText = await tool('wechat_prepare_text_batch', { chatIds: ['filehelper', batchContact.id],
    text: 'Synthetic batch draft for owner review', idempotencyKey: 'native-isolated-batch' });
  assert.deepEqual(batchText.items.map(item => [item.chatId, item.state]), [
    ['filehelper', 'awaiting_owner_approval'], [batchContact.id, 'awaiting_owner_approval'],
  ]);
  const batchReview = await getDashboard();
  for (const { approvalId } of batchText.items) {
    assert.ok(batchReview.includes(approvalId));
    assert.equal((await form(manage + '/send', sid, { ...owner, draftId: approvalId, action: 'deny' })).status, 303);
    assert.equal((await tool('wechat_get_send_status', { approvalId })).state, 'denied');
  }
  console.log('Listed native contacts and denied each isolated batch draft at the owner portal.');
  await approveSend('wechat_reply_message', { chatId: 'sim_mei', quoteId: matched.id, text: 'Synthetic reply', idempotencyKey: 'native-quote' });
  const reply = await poll('native quoted reply in a single-item page', async () => {
    const page = await tool('wechat_get_messages', { chatId: 'sim_mei', limit: 1 });
    return page.items.find(item => item.body === 'Synthetic reply' && item.content.quote);
  });
  assert.equal(reply.content.quote.originalStatus, 'outside_current_page');
  const verifiedQuote = (await tool('wechat_get_messages', { chatId: 'sim_mei', quoteOf: reply.id })).items[0].content.quote;
  assert.equal(verifiedQuote.originalStatus, 'available');
  assert.equal(verifiedQuote.original.id, matched.id);
  assert.equal(verifiedQuote.original.body, matched.body);
  await approveSend('wechat_send_attachment', { chatId: 'filehelper', name: 'fixture.txt', mime: 'text/plain',
    data: Buffer.from('Synthetic attachment').toString('base64'), idempotencyKey: 'native-file' });
  async function uploadBrowserFile(document, filename, mime, key) {
    const draft = await tool('wechat_request_attachment_upload', { chatId: 'filehelper', idempotencyKey: key });
    assert.equal(draft.state, 'awaiting_attachment_upload');
    assert.equal(draft.maxUploadBytes.file, 32 * 1024 * 1024);
    const entryUrl = new URL(draft.uploadUrl);
    assert.equal(entryUrl.origin, origin);
    const target = entryUrl.pathname + entryUrl.search;
    const page = await web(target, { headers: { Cookie: sid } });
    assert.match(await page.text(), /type="file"/);
    const upload = new FormData();
    upload.set('account', owner.account);
    upload.set('csrf', owner.csrf);
    upload.set('file', new Blob([document], { type: mime }), filename);
    const posted = await web(target, { status: 303, timeout: 25_000, headers: { Origin: origin, Cookie: sid }, body: upload });
    assert.equal(posted.headers.get('location'), manage + '?status=attachment_ready');
    const pending = await tool('wechat_get_send_status', { approvalId: draft.approvalId });
    assert.equal(pending.state, 'awaiting_owner_approval');
    assert.equal(pending.expiresAt, draft.expiresAt);
    const check = await web(manage + '/send?attachment=' + draft.approvalId, { headers: { Cookie: sid } });
    assert.deepEqual(Buffer.from(await check.arrayBuffer()), document);
    return draft;
  }
  const document = syntheticPdf({ padding: 220 * 1024 });
  const smallDraft = await uploadBrowserFile(document, 'fixture.pdf', 'application/pdf', 'native-pdf-owner-upload');
  await approveDraft(smallDraft.approvalId, 'regular PDF');
  const cachedDocument = (filename, client = mcp) => poll('native file readback for ' + filename, async () => {
    const history = await tool('wechat_search_messages', { chatId: 'filehelper', attachmentName: filename, limit: 5 }, client);
    for (const message of history.items.filter(item => item.direction === 'outgoing' && item.type === 49)) {
      const target = { chatId: 'filehelper', messageId: message.id };
      const list = await tool('wechat_get_media', target, client);
      const asset = list.assets.find(item => item.filename === filename && item.state === 'available');
      if (asset) return { ...target, assetId: asset.id };
    }
    return false;
  }, 90_000); // Allow one advertised rate-limit wait and the regular readback budget.
  async function stageNativeDocument(bytes, filename, key, client = mcp) {
    const uploaded = await hub.wechatAccounts.primary.api.upload(filename, 'application/octet-stream', bytes);
    assert.equal(typeof uploaded.id, 'string');
    await nativeCall(primary + '/sends', { token: scoped, status: [200, 202],
      body: { threadId: 'filehelper', kind: 'file', sourceId: uploaded.id }, headers: { 'Idempotency-Key': key } });
    return cachedDocument(filename, client);
  }
  const pdfSelection = await cachedDocument('fixture.pdf');
  const pdf = await tool('wechat_get_media', { ...pdfSelection, includeContent: true });
  assert.equal(pdf.mimeType, 'application/pdf');
  assert.deepEqual(Buffer.from(pdf.base64, 'base64'), document);
  const webp = await readFile(new URL('./wechat-sticker-sample.webp', import.meta.url));
  const webpSelection = await stageNativeDocument(webp, 'synthetic-webp-sticker.webp', 'native-webp-sticker');
  const nativeWebp = await tool('wechat_get_media', { ...webpSelection, includeContent: true });
  assert.equal(nativeWebp.mimeType, 'image/webp');
  assert.deepEqual(Buffer.from(nativeWebp.base64, 'base64'), webp);
  const webpFrames = await callTool({ name: 'wechat_get_media', arguments: { ...webpSelection, includeContent: true,
    output: 'multimodal', stickerFrames: true } });
  const webpAnimation = webpFrames.structuredContent.stickerAnimation;
  assert.equal(webpAnimation.format, 'webp');
  assert.deepEqual(webpAnimation.frames.map(frame => frame.atMilliseconds), [0, 180, 590]);
  assert.deepEqual(webpFrames.content.map(part => part.type), ['text', 'image', 'image', 'image']);
  assert.ok(webpAnimation.frames.every(frame => {
    const part = webpFrames.content[frame.contentIndex];
    return part.type === 'image' && part.mimeType === 'image/jpeg' && part.data.startsWith('/9j/');
  }));
  console.log('Read exact WebP bytes and timed JPEG samples from the isolated native WeChat cache.');
  const apng = await readFile(new URL('./wechat-sticker-sample.apng', import.meta.url));
  const apngSelection = await stageNativeDocument(apng, 'synthetic-sticker.apng', 'native-apng-sticker');
  const nativeApng = await tool('wechat_get_media', { ...apngSelection, includeContent: true, output: 'legacy' });
  assert.equal(nativeApng.mimeType, 'image/apng');
  assert.deepEqual(Buffer.from(nativeApng.base64, 'base64'), apng);
  const apngFrames = await callTool({ name: 'wechat_get_media_batch', arguments: {
    messages: [{ ...apngSelection, stickerFrames: true }], extractText: false,
  } });
  const apngAnimation = apngFrames.structuredContent.items[0].selected.stickerAnimation;
  assert.equal(apngAnimation.format, 'apng');
  assert.deepEqual(apngAnimation.frames.map(frame => [frame.atMilliseconds, frame.durationMilliseconds, frame.contentIndex]),
    [[0, 160, 1], [160, 270, 2], [430, 500, 3]]);
  assert.deepEqual(apngFrames.content.slice(1).map(part => part.mimeType), ['image/jpeg', 'image/jpeg', 'image/jpeg']);
  console.log('Read exact APNG source and three timed JPEG frames, excluding its poster, from isolated native WeChat.');
  const wxgf = await readFile(new URL('./wechat-media-sample.wxgf', import.meta.url));
  const wxgfName = 'synthetic-sticker.wxgf';
  const wxgfSelection = await stageNativeDocument(wxgf, wxgfName, 'native-wxgf-sticker');
  const wxgfLink = await tool('wechat_get_media', { ...wxgfSelection, downloadLink: true });
  assert.equal(wxgfLink.ownerConfirmationRequired, true);
  assert.equal(wxgfLink.base64, undefined);
  const wxgfUrl = new URL(wxgfLink.downloadUrl);
  assert.equal(wxgfUrl.origin, origin);
  const wxgfPath = wxgfUrl.pathname + wxgfUrl.search;
  const wxgfReview = await web(wxgfPath, { headers: { Cookie: sid } });
  const wxgfForm = { headers: { Origin: origin, Cookie: sid }, body: new URLSearchParams(ownerFields(await wxgfReview.text())) };
  const wxgfDownload = await web(wxgfPath, wxgfForm);
  assert.equal(wxgfDownload.headers.get('content-type'), 'application/octet-stream');
  assert.match(wxgfDownload.headers.get('content-disposition'), /attachment.*synthetic-sticker\.wxgf/);
  assert.deepEqual(Buffer.from(await wxgfDownload.arrayBuffer()), wxgf);
  await web(wxgfPath, { ...wxgfForm, status: 404 });
  console.log('Owner confirmation released the byte-exact WXGF original from the isolated native WeChat cache once.');
  const audioFiles = [];
  for (const [extension, mimeType] of [['m4a', 'audio/mp4'], ['flac', 'audio/flac']]) {
    const bytes = await readFile(new URL('./wechat-media-sample.' + extension, import.meta.url));
    const selection = await stageNativeDocument(bytes, 'synthetic-audio.' + extension, 'native-audio-' + extension);
    audioFiles.push({ bytes, mimeType, selection });
  }
  const nativeAudio = await callTool({ name: 'wechat_get_media_batch', arguments: {
    messages: audioFiles.map(file => file.selection), extractText: false,
  } });
  for (const [index, file] of audioFiles.entries()) {
    const item = nativeAudio.structuredContent.items[index];
    assert.equal(item.selected.mimeType, file.mimeType);
    const part = nativeAudio.content[item.contentIndexes[0]];
    assert.equal(part.type, 'audio');
    assert.equal(part.mimeType, file.mimeType);
    assert.deepEqual(Buffer.from(part.data, 'base64'), file.bytes);
  }
  console.log('Read byte-exact M4A and FLAC attachments from the native file cache.');
  try {
    for (const [selection, mime, metaKey, expected] of [[pdfSelection, 'application/pdf', 'pdf', document],
      [photo.selection, 'image/png', 'image', photo.bytes]]) {
      const card = await draftClient.callTool({ name: 'wechat_prepare_chat_attachment', arguments: selection });
      assert.equal(card.structuredContent.state, 'awaiting_approval');
      assert.equal(card.structuredContent.mimeType, mime);
      const target = new URL(card._meta.approvalUrl);
      assert.equal(target.origin, origin);
      const claim = () => draftClient.callTool({ name: 'wechat_claim_chat_attachment', arguments: { ticket: card._meta.ticket } });
      assert.equal((await claim()).structuredContent.error, 'owner_confirmation_required');
      const approved = await form(target.pathname + target.search, sid, { ...owner, decision: 'share_chatgpt' });
      assert.equal(approved.status, 303);
      const attachment = await claim();
      assert.deepEqual(attachment.structuredContent, { state: 'ready', mimeType: mime });
      assert.equal(attachment._meta.filename, card._meta.filename);
      assert.deepEqual(Buffer.from(attachment._meta[metaKey], 'base64'), expected);
      assert.equal((await claim()).structuredContent.error, 'download_unavailable');
      console.log('Owner approval released the verified native ' + mime + ' exactly once to the matching chat grant.');
    }
    const batch = await draftClient.callTool({ name: 'wechat_prepare_chat_attachments', arguments: { files: [pdfSelection, photo.selection] } });
    assert.equal(batch.structuredContent.state, 'awaiting_approval');
    assert.equal(batch.structuredContent.fileCount, 2);
    const batchUrl = new URL(batch._meta.approvalUrl);
    assert.equal(batchUrl.origin, origin);
    const batchPath = batchUrl.pathname + batchUrl.search;
    const claimBatch = () => draftClient.callTool({ name: 'wechat_claim_chat_attachment', arguments: { ticket: batch._meta.ticket } });
    assert.equal((await claimBatch()).structuredContent.error, 'owner_confirmation_required');
    const review = await (await web(batchPath, { headers: { Cookie: sid } })).text();
    assert.match(review, /批准这 2 份附件/);
    assert.ok(review.includes(pdfSelection.assetId) && review.includes(photo.selection.assetId));
    assert.equal((await form(batchPath, sid, { ...owner, decision: 'share_chatgpt' })).status, 303);
    const attachment = await claimBatch();
    assert.deepEqual(attachment.structuredContent, { state: 'ready', fileCount: 2 });
    assert.deepEqual(attachment._meta.files.map(file => [file.mimeType, Buffer.from(file.base64, 'base64')]),
      [['application/pdf', document], ['image/png', photo.bytes]]);
    assert.equal((await claimBatch()).structuredContent.error, 'download_unavailable');
    console.log('One owner approval released both verified native originals from distinct conversations to the same chat draft.');
  } finally { await draftClient.close(); }

  function exactPdf(length, options = {}) {
    const padding = length - 1024;
    const overhead = syntheticPdf({ ...options, padding }).length - padding;
    const bytes = syntheticPdf({ ...options, padding: length - overhead });
    assert.equal(bytes.length, length);
    return bytes;
  }
  // The upstream adapter implements the ordinary CDN path, without the large-file reservation.
  const tinyScan = await readFile(new URL('../test/fixtures/chat-draft.jpg', import.meta.url));
  const largeDocument = exactPdf(25 * 1024 * 1024 - 17, { scans: { jpeg: tinyScan, width: 8, height: 8, count: 1 } });
  const largeDraft = await uploadBrowserFile(largeDocument, 'large-fixture.pdf', 'application/pdf', 'native-large-pdf-owner-upload');
  await approveDraft(largeDraft.approvalId, 'PDF at the ordinary native send limit');
  const largeFixture = await cachedDocument('large-fixture.pdf');
  const inlineRead = await callTool({ name: 'wechat_get_media', arguments: { ...largeFixture, includeContent: true } });
  assert.equal(inlineRead.isError, true);
  assert.equal(JSON.parse(inlineRead.content[0].text).error, 'media_too_large');
  let largePageJpegs;
  if (existsSync('/usr/bin/pdftotext') && existsSync('/usr/bin/pdftoppm')) {
    const pages = await callTool({ name: 'wechat_get_media', arguments: { ...largeFixture, includeContent: true,
      output: 'multimodal', pdfPage: 1, pdfPageCount: 2, extractText: true } });
    assert.ok(!pages.isError);
    assert.deepEqual(pages.structuredContent.pdfPage, { number: 1, nextPage: null });
    assert.deepEqual(pages.structuredContent.pdfPages.map(page => [page.number, page.contentIndex]), [[1, 1], [2, 2]]);
    assert.match(pages.structuredContent.pdfPages[0].analysis.text, /Synthetic StickOS PDF/);
    assert.deepEqual(pages.content.map(part => part.type), ['text', 'image', 'image']);
    assert.notEqual(pages.content[1].data, pages.content[2].data);
    largePageJpegs = pages.content.slice(1).map(part => part.data);
    console.log('Read two pages of the cached 25 MiB native PDF without returning the document.');
  }
  const download = await tool('wechat_get_media', { ...largeFixture, downloadLink: true });
  assert.equal(download.ownerConfirmationRequired, true);
  assert.equal(download.base64, undefined);
  const downloadUrl = new URL(download.downloadUrl);
  assert.equal(downloadUrl.origin, origin);
  const downloadPath = downloadUrl.pathname + downloadUrl.search;
  const gate = await web(downloadPath);
  assert.match(await gate.text(), /验证器 6 位动态码/);
  await web(downloadPath, { status: 401, headers: { Origin: origin }, body: new URLSearchParams(owner) });
  const review = await web(downloadPath, { headers: { Cookie: sid } });
  const reviewPage = await review.text();
  assert.match(reviewPage, /确认下载<\/button>/);
  const downloadFields = ownerFields(reviewPage);
  const downloadForm = { headers: { Origin: origin, Cookie: sid }, body: new URLSearchParams(downloadFields) };
  const file = await web(downloadPath, downloadForm);
  assert.match(file.headers.get('content-disposition'), /attachment.*large-fixture\.pdf/);
  assert.match(file.headers.get('cache-control'), /no-store/);
  assert.deepEqual(Buffer.from(await file.arrayBuffer()), largeDocument);
  await web(downloadPath, { ...downloadForm, status: 404 });

  const fullDraft = await uploadBrowserFile(exactPdf(32 * 1024 * 1024), 'full-limit-fixture.pdf',
    'application/pdf', 'native-multiphase-boundary');
  await submitApproval(fullDraft.approvalId);
  const boundary = await poll('native simulator rejects the real multi-phase route', async () => {
    const status = await tool('wechat_get_send_status', { approvalId: fullDraft.approvalId });
    assert.equal(status.state, 'done');
    const result = JSON.parse(status.result.content[0].text);
    assert.ok(result.sendId);
    return result.error === 'send_rejected' && result;
  });
  const rejected = await (await nativeCall(primary + '/sends/' + encodeURIComponent(boundary.sendId), { token: scoped })).json();
  assert.equal(rejected.state, 'unsupported');
  assert.equal(rejected.reason, 'unsupported_media');
  assert.equal(boundary.nativeReason, rejected.reason);
  const rejectedReceipt = await web(manage + '/send?receipt=' + fullDraft.approvalId, { headers: { Cookie: sid } });
  assert.match(rejectedReceipt.headers.get('cache-control'), /no-store/);
  const rejectedPage = await rejectedReceipt.text();
  assert.match(rejectedPage, /当前微信传输环境不支持这次附件发送/);
  assert.doesNotMatch(rejectedPage, /full-limit-fixture\.pdf|sourceId|filehelper/);
  const acceptedReceipt = await web(manage + '/send?receipt=' + largeDraft.approvalId, { headers: { Cookie: sid } });
  assert.match(await acceptedReceipt.text(), /微信已受理/);
  await web(manage + '/send?attachment=' + fullDraft.approvalId, { status: 404, headers: { Cookie: sid } });

  await approveSend('wechat_send_attachment', { chatId: 'filehelper', name: 'fixture.png', mime: 'image/png',
    data: (await QRCode.toBuffer('Synthetic test image without any login material')).toString('base64'), idempotencyKey: 'native-image' });
  const sentImage = await poll('saved synthetic image', async () => (await tool('wechat_get_messages', { chatId: 'filehelper' }))
    .items.find(item => item.direction === 'outgoing' && item.type === 3));
  const mediaList = await tool('wechat_get_media', { chatId: 'filehelper', messageId: sentImage.id });
  const imageAsset = mediaList.assets.find(asset => asset.kind === 'image' && asset.state === 'available');
  assert.ok(imageAsset, 'Missing cached native image asset');
  const cached = await tool('wechat_get_media', { chatId: 'filehelper', messageId: sentImage.id, assetId: imageAsset.id, includeContent: true });
  assert.match(cached.mimeType, /^image\/(?:jpeg|png)$/);
  assert.equal(Buffer.from(cached.base64, 'base64').length, cached.byteLength);
  const imageResult = await callTool({ name: 'wechat_get_media', arguments: { chatId: 'filehelper', messageId: sentImage.id,
    assetId: imageAsset.id, includeContent: true, output: 'multimodal' } });
  assert.equal(imageResult.structuredContent.base64, undefined);
  assert.equal(imageResult.content[1].type, 'image');
  assert.deepEqual(Buffer.from(imageResult.content[1].data, 'base64'), Buffer.from(cached.base64, 'base64'));

  const largeImage = gunzipSync(await readFile(new URL('./wechat-chat-large-sample.png.gz', import.meta.url)));
  assert.equal(largeImage.length, 2_766_492);
  const imageDraft = await uploadBrowserFile(largeImage, 'large-fixture.png', 'image/png', 'native-large-image-owner-upload');
  await approveDraft(imageDraft.approvalId, 'large PNG');
  const largeSentImage = await poll('saved larger synthetic image', async () => (await tool('wechat_get_messages', { chatId: 'filehelper' }))
    .items.find(item => item.id !== sentImage.id && item.direction === 'outgoing' && item.type === 3));
  const largeImageMedia = await tool('wechat_get_media', { chatId: 'filehelper', messageId: largeSentImage.id });
  assert.ok(largeImageMedia.assets.some(asset => asset.kind === 'image' && asset.state === 'available'));
  const largeChat = (await authorize(resource, 'wechat:read', largeDraftRecovery, 'https://chatgpt.com/connector_platform_oauth_redirect')).client;
  try {
    // Stage the PNG as a file and locate it through the new read-only grant used to claim it.
    const largeSelection = await stageNativeDocument(largeImage, 'large-original-fixture.png', 'native-large-png-original', largeChat);
    const card = await largeChat.callTool({ name: 'wechat_prepare_chat_attachment', arguments: largeSelection });
    assert.equal(card.structuredContent.state, 'awaiting_approval');
    assert.equal(card.structuredContent.mimeType, 'image/png');
    const claim = () => largeChat.callTool({ name: 'wechat_claim_chat_attachment', arguments: { ticket: card._meta.ticket } });
    assert.equal((await claim()).structuredContent.error, 'owner_confirmation_required');
    const url = new URL(card._meta.approvalUrl);
    assert.equal(url.origin, origin);
    assert.equal((await form(url.pathname + url.search, sid, { ...owner, decision: 'share_chatgpt' })).status, 303);
    const result = await claim();
    assert.deepEqual(Buffer.from(result._meta.image, 'base64'), largeImage);
    assert.equal((await claim()).structuredContent.error, 'download_unavailable');
    console.log('Approval released the 2,766,492-byte native PNG exactly once without resizing.');
  } finally { await largeChat.close(); }

  const remote = hub.resources.find(({ url }) => url !== resource);
  assert.match(remote.path, /^\/wechat\/accounts\/[a-f0-9]{32}\/mcp$/);
  const remoteMeta = '/.well-known/oauth-protected-resource' + remote.path;
  const anonymous = await web(remote.path, { status: 401 });
  assert.ok(anonymous.headers.get('www-authenticate').includes(origin + remoteMeta));
  assert.equal((await (await web(remoteMeta)).json()).resource, remote.url);
  const otherGrant = await authorize(remote.url, remote.scopes.join(' '), secondaryRecovery);
  secondaryMcp = otherGrant.client;
  await web(remote.path, { headers: primaryGrant.headers, status: 401 });
  await web('/wechat/mcp', { headers: otherGrant.headers, status: 401 });
  assert.equal((await secondaryMcp.listTools()).tools.length, 18);
  assert.equal((await tool('wechat_get_connection_status', {}, secondaryMcp)).accountId, otherId);
  const invite = new URL((await tool('wechat_request_login', {}, secondaryMcp)).url);
  const handoff = await web(invite.pathname + invite.search, { headers: { Cookie: sid } });
  assert.match(await handoff.text(), /查看这个账号的登录状态/);
  assert.equal(field(await getDashboard(), 'account'), accountId);

  await form(manage, sid, { ...owner, selectAccount: otherId });
  await web(liveView, { status: 204, headers: { Cookie: sid } });
  const otherDashboard = await getDashboard();
  const otherOwner = { account: field(otherDashboard, 'account'), csrf: field(otherDashboard, 'csrf') };
  assert.equal(otherOwner.account, otherId);
  assert.ok(otherDashboard.includes(remote.url));
  assert.doesNotMatch(otherDashboard, /<code>(?:sim_mei|filehelper)<\/code>/);
  // The simulator issues a two-minute QR at its virtual time. The HTTP login
  // portal checks wall time and the media journey can take more than two minutes.
  await advanceScenarioTo(Math.floor(Date.now() / 1000));
  await form(manage + '/login', sid, otherOwner);
  await poll('secondary protected synthetic QR', async () => {
    const response = await web(manage + '/qr', { status: [200, 404], headers: { Cookie: sid } });
    if (!response.ok) return false;
    assert.match(response.headers.get('cache-control'), /no-store/);
    return (await response.arrayBuffer()).byteLength > 100;
  });
  await controlCall({ op: 'login', account: otherId, status: 'scanned' });
  await poll('secondary phone approval interface', async () => (await (await web(manage + '/login', { headers: { Cookie: sid } })).text()).includes('请在手机确认'));
  await controlCall({ op: 'login', account: otherId, status: 'approved' });
  const otherNative = await poll('secondary native signed in', async () => {
    const status = await (await nativeCall(secondary)).json();
    return status.connection === 'online' && status;
  }, 75_000);
  const firstNative = await currentNative();
  assert.equal(firstNative.connection, 'online');
  assert.notEqual(firstNative.ownUsername, otherNative.ownUsername);
  const otherAccount = hub.wechatAccounts.entries.get(otherId);
  assert.equal(await otherAccount.check(), true);
  assert.deepEqual(otherAccount.vault.rules(), []);
  assert.equal(otherAccount.vault.savedMessage(matched.id, Date.now()), undefined);
  assert.equal((await tool('wechat_get_connection_status', {}, secondaryMcp)).state, 'online');
  assert.equal((await tool('wechat_get_retention_status', {}, secondaryMcp)).nativeAutoDownloadMaxBytes, initialLimit);
  assert.deepEqual((await tool('wechat_get_messages', { source: 'retained', chatId: 'sim_mei' }, secondaryMcp)).items, []);
  assert.equal((await tool('wechat_get_connection_status')).accountId, accountId);
  assert.deepEqual((await tool('wechat_get_messages', { source: 'retained', chatId: 'sim_mei' })).items.map(item => item.id).sort(),
    [matched.id, savedTeacherDirect.id].sort());
  await form(manage, sid, { ...otherOwner, selectAccount: accountId });
  const returned = await getDashboard();
  owner = ownerFields(returned);
  assert.equal(owner.account, accountId);
  assert.match(returned, /<code>sim_mei<\/code>/);
  const returnedListener = { ...listener, ...owner };
  await form(manage + '/policy', sid, returnedListener);
  assert.deepEqual((await tool('wechat_get_messages', { chatId: 'sim_mei', source: 'retained' })).items, []);
  await form(manage + '/policy', sid, { ...owner, chatId: 'sim_mei', action: 'remove' });
  const deniedPreview = (await tool('wechat_list_chats', { includePreview: true })).items.find(item => item.id === 'sim_mei')?.lastMessage;
  assert.equal(deniedPreview?.text, undefined);
  await form(manage + '/policy', sid, { ...returnedListener, retain: 'on' });
  assert.deepEqual((await tool('wechat_get_messages', { chatId: 'sim_mei', source: 'retained' })).items, []);

  await nativeCall(primary + '/auth/logout-local', { method: 'POST' });
  await poll('synthetic local logout', async () => (await currentNative()).connection === 'disconnected');
  advanceOperatorTime = 46_000;
  const savedDevice = await tool('wechat_request_login', { method: 'saved-device' });
  assert.equal(savedDevice.requestStatus, 'login_started');
  await poll('saved device recovery', async () => (await currentNative()).connection === 'online', 75_000);
  await web(manage + '/qr', { headers: { Cookie: sid }, status: 404 });
  console.log('Existing isolated native profile recovered through the chat saved-device request without a QR.');

  const interruptedSend = { chatId: 'filehelper', text: 'Synthetic message with lost gateway receipt', idempotencyKey: 'native-interrupted-receipt' };
  const waiting = await tool('wechat_send_message', interruptedSend);
  assert.equal(waiting.state, 'awaiting_owner_approval');
  const vault = hub.wechatAccounts.primary.vault;
  // Snapshot the boundary where the gateway claimed approval but lost the native result.
  const claimed = vault.claimDraft(waiting.approvalId, Date.now());
  assert.equal(claimed.payload.text, interruptedSend.text);
  assert.equal(vault.draft(waiting.approvalId, Date.now()).payload, undefined);
  const sendKey = sha256(JSON.stringify([accountId, claimed.grantId, interruptedSend.idempotencyKey]));
  const sent = await (await nativeCall(primary + '/sends', { token: scoped, status: [200, 202],
    body: { threadId: 'filehelper', text: interruptedSend.text }, headers: { 'Idempotency-Key': sendKey } })).json();
  await poll('native result exists before restart', async () => {
    const reply = await (await nativeCall(primary + '/sends/' + encodeURIComponent(sent.id), { token: scoped })).json();
    return ['accepted', 'succeeded'].includes(reply.state);
  });
  await closeServer(server);
  server.off('request', hub.app);
  hub.close();
  hub = createHub(config, auth, Date.now, syntheticReceiver);
  server.on('request', hub.app);
  await listen(server, port);
  const recovered = await tool('wechat_get_send_status', { approvalId: waiting.approvalId });
  assert.equal(recovered.state, 'done');
  const result = JSON.parse(recovered.result.content[0].text);
  assert.equal(result.sendId, sent.id);
  assert.ok(['accepted', 'succeeded'].includes(result.state));

  await poll('unused TOTP window for the direct-send authorization test', () => {
    const step = Math.floor(Date.now() / 30_000);
    return [step - 1, step, step + 1].some(value => !usedSteps.has(value));
  }, 35_000);
  const directSid = await signIn();
  const directDashboard = await (await web(manage, { headers: { Cookie: directSid } })).text();
  const directOwner = { ...ownerFields(directDashboard), view: field(directDashboard, 'view') };
  const directPolicy = { ...directOwner, chatId: 'filehelper', action: 'save', sendMode: 'direct' };
  const directConfirmation = await web(manage + '/policy', { headers: { Origin: origin, Cookie: directSid },
    body: new URLSearchParams(directPolicy) });
  const directTicket = field(await directConfirmation.text(), 'directTicket');
  const policyBeforeDirect = await tool('wechat_list_send_whitelist', { chatId: 'filehelper' });
  assert.equal(policyBeforeDirect.mode, 'approval');
  assert.equal(policyBeforeDirect.textSendAvailability, 'approval_required');
  assert.equal(policyBeforeDirect.clientSendAuthorized, true);
  await form(manage + '/policy', directSid, { ...directOwner, action: 'confirm_direct', directTicket });
  const policyAfterDirect = await tool('wechat_list_send_whitelist', { chatId: 'filehelper' });
  assert.equal(policyAfterDirect.mode, 'direct');
  assert.equal(policyAfterDirect.textSendAvailability, 'direct');
  const directText = { chatId: 'filehelper', text: 'Synthetic direct-only receipt verification', idempotencyKey: 'native-direct-text' };
  const direct = await tool('wechat_send_message', { ...directText, requireDirect: true });
  assert.equal(direct.authorizationMode, 'direct');
  assert.equal(direct.chatId, directText.chatId);
  assert.equal(direct.ownerConfirmationRequired, false);
  assert.ok(['accepted', 'sent'].includes(direct.deliveryStatus));
  assert.equal(direct.sent, direct.deliveryStatus === 'sent' ? true : null);
  assert.equal(direct.message, direct.sent ? '微信已确认发送成功。' : '微信已受理，发送成功仍待确认。');
  const nativeDirect = await (await nativeCall(primary + '/sends/' + encodeURIComponent(direct.sendId), { token: scoped })).json();
  assert.equal(nativeDirect.state, 'accepted');
  assert.equal(nativeDirect.destination, directText.chatId);
  assert.match(nativeDirect.serverId, /^[1-9]\d{0,19}$/);
  const repeatedDirect = await tool('wechat_send_message', directText);
  assert.equal(repeatedDirect.sendId, direct.sendId);
  assert.equal(repeatedDirect.replayed, true);
  const confirmedDirect = await tool('wechat_get_send_status', { approvalId: direct.approvalId });
  assert.equal(confirmedDirect.sendId, direct.sendId);
  assert.equal(confirmedDirect.sent, true);
  assert.equal(confirmedDirect.deliveryStatus, 'sent');
  const officeOriginals = [];
  for (const [kind, marker] of [['docx', 'STICKOS OFFICE 9137'], ['xlsx', 'STICKOS SHEET 6248']]) {
    const bytes = await readFile(new URL(`./wechat-media-sample.${kind}`, import.meta.url));
    const name = `native-office-fixture.${kind}`;
    const file = await tool('wechat_send_attachment', { chatId: 'filehelper', name,
      mime: officeMimeTypes[kind], data: bytes.toString('base64'), idempotencyKey: `native-${kind}-approved` });
    assert.equal(file.state, 'awaiting_owner_approval');
    await form(manage + '/send', directSid, { ...directOwner, draftId: file.approvalId, action: 'approve' });
    await poll(`${kind} native send receipt`, async () => {
      const status = await tool('wechat_get_send_status', { approvalId: file.approvalId });
      return ['sent', 'accepted'].includes(status.deliveryStatus);
    });
    const selection = await cachedDocument(name);
    const received = await tool('wechat_get_media', { ...selection, includeContent: true });
    assert.equal(received.mimeType, officeMimeTypes[kind]);
    assert.ok(received.analysis.text.includes(marker));
    assert.deepEqual(Buffer.from(received.base64, 'base64'), bytes);
    officeOriginals.push({ selection, bytes });
  }
  console.log('Approved both synthetic DOCX and XLSX sends through the native daemon and read back exact originals.');
  const policyHtml = await (await web(manage, { headers: { Cookie: directSid } })).text();
  const revokeForm = [...policyHtml.matchAll(/<form[^>]*>(.*?)<\/form>/gs)]
    .map(match => match[1]).find(body => body.includes('value="revoke_direct"') && body.includes('value="filehelper"'));
  assert.ok(revokeForm);
  await form(manage + '/policy', directSid, { ...directOwner, chatId: 'filehelper', action: 'revoke_direct',
    ruleStamp: field(revokeForm, 'ruleStamp') });
  const afterRevocation = await callTool({ name: 'wechat_send_message', arguments: {
    ...directText, idempotencyKey: 'native-after-direct', requireDirect: true,
  } });
  assert.equal(afterRevocation.isError, true);
  assert.equal(afterRevocation.structuredContent.error, 'direct_send_not_authorized');
  assert.equal(afterRevocation.structuredContent.state, 'denied');
  assert.equal(afterRevocation.structuredContent.idempotencyKey, 'native-after-direct');
  assert.equal(afterRevocation.structuredContent.sent, false);
  assert.equal(afterRevocation.structuredContent.approvalId, undefined);
  const afterDirect = await tool('wechat_send_message', { ...directText, idempotencyKey: 'native-after-direct' });
  assert.equal(afterDirect.state, 'awaiting_owner_approval');
  assert.equal(afterDirect.ownerConfirmationRequired, true);
  assert.equal(afterDirect.sent, false);
  assert.equal(afterDirect.message, '已创建草稿，待本人在 StickOS 管理页审批。');
  await form(manage + '/policy', directSid, { ...directPolicy, sendMode: 'disabled' });
  await form(manage + '/policy', directSid, { ...directPolicy, sendMode: 'approval' });
  const invalidated = await tool('wechat_get_send_status', { approvalId: afterDirect.approvalId });
  assert.equal(invalidated.chatId, undefined);
  assert.equal(invalidated.sent, false);
  assert.equal(invalidated.failureCode, 'send_authorization_revoked');
  assert.equal((await tool('wechat_send_message', { ...directText, idempotencyKey: 'native-after-direct' })).state, 'denied');
  console.log('One owner grant enabled an isolated direct text send, a confirmed WeChat server receipt and immediate return to approval.');
  console.log('Disabling the recipient voided a pending send even after approval mode was restored.');

  const localOffice = existsSync(new URL('../runtime/legacy-office/xlrd/__init__.py', import.meta.url));
  const localMandarin = localVideo && existsSync(new URL('../runtime/sensevoice/model.int8.onnx', import.meta.url));
  const localPdf = ['/usr/bin/pdftotext', '/usr/bin/pdftoppm', '/usr/bin/tesseract'].every(path => existsSync(path));
  {
    const { client } = await authorize(resource, 'wechat:read', mediaRecovery, 'https://chatgpt.com/connector_platform_oauth_redirect');
    try {
      async function cacheAttachment(file, filename, key) {
        const bytes = await readFile(new URL('../ops/' + file, import.meta.url));
        return stageNativeDocument(bytes, filename, key, client);
      }
      async function approveUncachedLargeMedia(bytes, kind, filename, range) {
        // The isolated upstream has fixed-size built-in receive fixtures. Register
        // one synthetic CDN object so the real native download verifies the bytes.
        const md5 = createHash('md5').update(bytes).digest('hex');
        const sha256 = createHash('sha256').update(bytes).digest('hex');
        const fileId = 'simm_' + randomBytes(16).toString('hex');
        const key = randomBytes(16);
        const cipher = createCipheriv('aes-128-ecb', key, null);
        const encrypted = Buffer.concat([cipher.update(bytes), cipher.final()]);
        const descriptor = { file_id: fileId, aes_key: [...key], quality: kind, expected_bytes: bytes.length,
          expected_md5: md5, strict_size: true, expires_at: null };
        const metadata = { descriptor, plaintext_bytes: bytes.length, md5, sha256, file_name: filename, width: null, height: null };
        assert.equal(scenarioDatabase.prepare('INSERT INTO media_objects(account,id,quality,metadata,encrypted) VALUES(?,?,?,?,?)')
          .run(accountId, fileId, kind === 'file' ? 5 : 4, JSON.stringify(metadata), encrypted).changes, 1);
        const aes = key.toString('hex');
        const xml = kind === 'file'
          ? `<msg><appmsg><title>${filename}</title><type>6</type><appattach><totallen>${bytes.length}</totallen><fileext>pdf</fileext>`
            + `<cdnattachurl>${fileId}</cdnattachurl><aeskey>${aes}</aeskey></appattach><md5>${md5}</md5></appmsg></msg>`
          : `<msg><videomsg cdnrawvideourl="${fileId}" cdnrawvideoaeskey="${aes}" rawlength="${bytes.length}" rawmd5="${md5}" playlength="60"/></msg>`;
        await controlCall({ op: 'inbound', account: accountId, peer: group.id, sender: teacherId, body: xml, notify: false });
        const type = kind === 'file' ? 49 : 43;
        const serverId = markSyntheticMessageType(scenarioDatabase, accountId, xml, type);
        await controlCall({ op: 'notify', account: accountId });
        const message = await poll('incoming large ' + kind, async () => (await tool('wechat_get_messages', {
          chatId: group.id, limit: 25,
        }, client)).items.find(item => item.type === type && item.serverId === serverId));
        const input = { chatId: group.id, messageId: message.id };
        const asset = (await tool('wechat_get_media', input, client)).assets.find(item => item.kind === kind && item.variant === 'original');
        assert.equal(asset?.cacheStatus, 'downloadable');
        assert.equal(asset.advertisedByteLength, bytes.length);
        assert.equal(asset.downloadAvailability, 'owner_approval_required');
        const selection = { ...input, assetId: asset.id };
        const request = (name, args) => callTool({ name, arguments: args }, client);
        assert.equal((await request('wechat_request_media_download', selection)).structuredContent.error, 'media_download_owner_approval_required');
        const card = await request('wechat_prepare_chat_attachment', { ...selection, downloadIfNeeded: true, ...range });
        assert.equal(card.structuredContent.state, 'awaiting_approval', JSON.stringify(card.structuredContent));
        assert.equal(card.structuredContent.downloadCount, 1);
        const claim = () => request('wechat_claim_chat_attachment', { ticket: card._meta.ticket });
        assert.equal((await claim()).structuredContent.error, 'owner_confirmation_required');
        const nativeAsset = async () => (await (await nativeCall(primary + '/messages/' + encodeURIComponent(message.id) + '/media')).json())
          .items.find(item => item.id === asset.id);
        const before = await nativeAsset();
        assert.equal(before.state, 'pending');
        assert.equal(before.jobId ?? null, null);
        const target = new URL(card._meta.approvalUrl);
        const path = target.pathname + target.search;
        const review = await (await web(path, { headers: { Cookie: directSid } })).text();
        assert.match(review, /批准所选附件的下载和分享/);
        assert.ok(review.includes(asset.id));
        await form(path, directSid, { ...directOwner, decision: 'share_chatgpt' });
        const ready = await poll('approved native download of large ' + kind, async () => {
          const result = await claim();
          assert.ok(!result.isError, JSON.stringify(result.structuredContent));
          return result.structuredContent.state === 'ready' && result;
        }, 45_000);
        const after = await nativeAsset();
        assert.equal(after.state, 'available');
        assert.equal(after.byteLength, bytes.length);
        assert.equal(after.sha256, sha256);
        assert.match(after.jobId, /^job_[a-f0-9-]{36}$/);
        const job = await (await nativeCall(primary + '/jobs/' + encodeURIComponent(after.jobId))).json();
        assert.equal(job.assetId, asset.id);
        assert.equal(job.state, 'available');
        const [file] = ready._meta.files;
        assert.equal(file.base64, undefined);
        assert.equal((await claim()).structuredContent.error, 'download_unavailable');
        return file;
      }
      const named = await tool('wechat_search_messages', { ...noticeFilters, kinds: ['file'], attachmentName: 'SIMULATOR-NOTE.TXT' }, client);
      const found = named.items.find(item => item.id === note.selection.messageId);
      assert.ok(found, 'The exact native filename did not match');
      assert.equal(found.body, null);
      assert.deepEqual(found.content.media, { chatId: group.id, messageId: note.selection.messageId });
      assert.deepEqual(found.content.matchedAttachments, [{ assetId: note.selection.assetId,
        filename: 'simulator-note.txt', cacheStatus: 'cached' }]);
      const globalNamed = await tool('wechat_search_messages', { senderId: teacherId, date, timeZone, kinds: ['file'],
        attachmentName: 'simulator-note' }, client);
      assert.ok(globalNamed.items.some(item => item.threadId === group.id && item.id === note.selection.messageId));
      console.log('Found the exact native file by name even though its message body is null.');

      const miniXml = '<msg><appmsg><type>33</type><title>Synthetic mini program title</title><des>Hidden mini program description</des>'
        + '<weappinfo><pagepath>pages/synthetic/index</pagepath></weappinfo></appmsg></msg>';
      await controlCall({ op: 'inbound', account: accountId, peer: group.id, sender: teacherId, body: miniXml, notify: false });
      markSyntheticMessageType(scenarioDatabase, accountId, miniXml);
      await controlCall({ op: 'notify', account: accountId });
      const mini = await poll('native mini program card', async () => (await tool('wechat_search_messages', { ...noticeFilters,
        kinds: ['mini_program'] }, client)).items.find(item => item.appMessageType === 33));
      assert.equal(mini.body, null);
      assert.equal(mini.content.linkAvailable, false);
      assert.deepEqual(mini.content.miniProgram, { metadataStatus: 'native_unavailable', openInWeChat: true });
      assert.doesNotMatch(JSON.stringify(mini), /Hidden mini program description|pages\/synthetic|Synthetic mini program title/);
      console.log('The native mini program message identified its kind while withholding unavailable metadata.');

      const thumbnail = scenarioDatabase.prepare(`SELECT metadata FROM media_objects
        WHERE account=? AND quality=3 AND json_extract(metadata, '$.sha256')=? LIMIT 1`)
        .get(accountId, createHash('sha256').update(photo.bytes).digest('hex'));
      assert.ok(thumbnail, 'The simulator did not register the synthetic photo thumbnail');
      const fixture = JSON.parse(thumbnail.metadata).descriptor;
      assert.ok(fixture.quality === 'thumbnail' && /^simm_[a-f0-9]+$/.test(fixture.file_id) && fixture.aes_key?.length === 16);
      const title = '合成校务公告封面';
      const coverXml = '<msg><appmsg><type>5</type><title>' + title + '</title><des>合成内容</des>'
        + '<url>https://example.invalid/synthetic-school-notice</url><appattach><cdnthumburl>' + fixture.file_id + '</cdnthumburl>'
        + '<cdnthumbaeskey>' + Buffer.from(fixture.aes_key).toString('hex') + '</cdnthumbaeskey></appattach></appmsg></msg>';
      await controlCall({ op: 'inbound', account: accountId, peer: group.id, sender: teacherId, body: coverXml, notify: false });
      markSyntheticMessageType(scenarioDatabase, accountId, coverXml);
      await controlCall({ op: 'notify', account: accountId });
      const card = await poll('native article card', async () => (await tool('wechat_search_messages', { ...noticeFilters, kinds: ['link'] }, client))
        .items.find(item => item.content.link?.title === title));
      const cover = (await tool('wechat_get_media', card.content.media, client)).assets.find(item => item.filename === 'link-preview');
      assert.ok(cover?.kind === 'image' && cover.variant === 'thumbnail' && cover.advertisedByteLength === undefined);
      if (cover.cacheStatus === 'downloadable') assert.equal(cover.downloadAvailability, 'requestable');
      const coverInput = { ...card.content.media, assetId: cover.id };
      const receipt = await tool('wechat_request_media_download', coverInput, client);
      if (receipt.cacheStatus !== 'cached') {
        assert.ok(receipt.jobId, 'The native gateway request did not identify a thumbnail job');
        await poll('cache the exact article thumbnail', async () => {
          const status = await tool('wechat_get_media', coverInput, client);
          return status.assets.some(item => item.id === cover.id && item.cacheStatus === 'cached');
        });
      }
      const cardImage = await client.callTool({ name: 'wechat_get_media', arguments: { ...coverInput, includeContent: true, output: 'multimodal' } });
      assert.ok(!cardImage.isError);
      assert.equal(cardImage.content[1]?.type, 'image');
      assert.equal(cardImage.content[1].mimeType, 'image/png');
      assert.deepEqual(Buffer.from(cardImage.content[1].data, 'base64'), photo.bytes);
      assert.ok(!JSON.stringify({ card, cover, receipt, result: cardImage.structuredContent }).includes(fixture.file_id));
      console.log('Read the exact native article thumbnail as ImageContent after a scoped request. Initial cache: ' + cover.cacheStatus);
      if (localVideo) {
        const channelsXml = '<msg><appmsg><type>51</type><title>Synthetic upgrade notice</title>'
          + '<finderFeed><objectId>90017</objectId><objectNonceId>9182_fixture_context</objectNonceId><feedType>4</feedType>'
          + '<nickname>合成实验频道</nickname><desc>周四带蓝色活页夹</desc><mediaCount>1</mediaCount><mediaList><media>'
          + '<videoPlayDuration>96</videoPlayDuration><url>https://example.invalid/fixture-playback</url><mediaType>4</mediaType>'
          + '</media></mediaList></finderFeed></appmsg></msg>';
        await controlCall({ op: 'inbound', account: accountId, peer: group.id, sender: teacherId, body: channelsXml, notify: false });
        markSyntheticMessageType(scenarioDatabase, accountId, channelsXml);
        await controlCall({ op: 'notify', account: accountId });
        const channels = await poll('native Channels video card', async () => {
          const result = await tool('wechat_search_messages', { ...noticeFilters, kinds: ['video'] }, client);
          return result.items.find(item => item.type === 49 && item.appMessageType === 51);
        });
        assert.equal(channels.content.kind, 'link');
        assert.equal(channels.content.video.source, 'wechat_channels');
        assert.equal(channels.content.link.sourceName, '合成实验频道');
        assert.equal(channels.content.link.durationSeconds, 96);
        const listed = await tool('wechat_get_media', channels.content.media, client);
        const pending = listed.assets.find(item => item.kind === 'video');
        assert.equal(pending?.cacheStatus, 'downloadable');
        assert.equal(pending.downloadAvailability, 'size_unverified');
        assert.equal(pending.autoDownloadAllowed, false);
        assert.equal(pending.advertisedByteLength, undefined);
        assert.doesNotMatch(JSON.stringify({ channels, listed }), /fixture-playback|fixture_context|90017/);
        console.log('Found a native Channels video in the video filter with only scoped media metadata.');
        const asset = await cacheAttachment('wechat-media-sample-video-window.mp4', 'timed-notice.mp4', 'video-window-native-fixture');
        const first = await client.callTool({ name: 'wechat_get_media', arguments: {
          ...asset, includeContent: true, output: 'multimodal', videoStartSeconds: 0,
        } });
        assert.ok(!first.isError);
        assert.deepEqual(first.content.map(part => part.type), ['text', 'image', 'image']);
        assert.deepEqual(first.structuredContent.analysis.videoSegment, { startSeconds: 0, endSeconds: 45, nextStartSeconds: 45 });
        const second = await client.callTool({ name: 'wechat_get_media_batch', arguments: {
          messages: [{ ...asset, videoStartSeconds: first.structuredContent.analysis.videoSegment.nextStartSeconds }], output: 'text',
        } });
        assert.ok(!second.isError);
        assert.deepEqual(second.content.map(part => part.type), ['text']);
        const last = second.structuredContent.items[0].selected;
        assert.deepEqual(last.analysis.videoSegment, { startSeconds: 45, endSeconds: 60, nextStartSeconds: null });
        assert.deepEqual(last.analysis.subtitles.cues.map(cue => [cue.startSeconds, cue.endSeconds]), [[45, 48], [50, 55]]);
        assert.match(last.analysis.subtitles.text, /HAND IN ON FRIDAY/);
        assert.doesNotMatch(last.analysis.subtitles.text, /BRING A RULER/);
        assert.deepEqual(last.frameTimes, [45, 52.5]);
        if (existsSync('/usr/bin/tesseract')) assert.match(last.analysis.frameOcr[0].text, /END CEDAR 907314/);
        console.log('Read timed images and overlapping subtitles from the same native MP4 cache entry.');
        const preview = await client.callTool({ name: 'wechat_prepare_chat_attachment',
          arguments: { ...asset, videoStartSeconds: 45 } });
        const context = { mimeType: 'video/mp4', delivery: 'model_context', videoPreview: true };
        assert.equal(preview.structuredContent.state, 'awaiting_approval', JSON.stringify(preview.structuredContent));
        for (const [key, value] of Object.entries(context)) assert.equal(preview.structuredContent[key], value);
        assert.equal(preview._meta.files, undefined);
        const claimPreview = () => client.callTool({ name: 'wechat_claim_chat_attachment', arguments: { ticket: preview._meta.ticket } });
        assert.equal((await claimPreview()).structuredContent.error, 'owner_confirmation_required');
        const target = new URL(preview._meta.approvalUrl);
        await form(target.pathname + target.search, directSid, { ...directOwner, decision: 'share_chatgpt' });
        const released = await claimPreview();
        assert.deepEqual(released.structuredContent, { state: 'ready', ...context });
        const [file] = released._meta.files;
        const exact = await client.callTool({ name: 'wechat_get_media', arguments: {
          ...asset, includeContent: true, output: 'multimodal', videoStartSeconds: 45,
        } });
        assert.deepEqual(file.video.frames.map(({ atSeconds }) => atSeconds), last.frameTimes);
        assert.deepEqual(file.video.frames.map(({ base64 }) => base64), exact.content.slice(1).map(part => part.data));
        assert.equal(file.video.subtitles.text, last.analysis.subtitles.text);
        assert.equal(file.base64, undefined);
        assert.deepEqual(released.content.map(part => part.type), ['text']);
        assert.equal((await claimPreview()).structuredContent.error, 'download_unavailable');
        console.log('Owner-approved native MP4 preview returned the exact sampled JPEGs and timed captions without original video bytes.');
        const largeVideo = gunzipSync(await readFile(new URL('./wechat-context-sample-video.mp4.gz', import.meta.url)));
        assert.equal(largeVideo.length, 20 * 1024 * 1024);
        const approvedOriginal = await approveUncachedLargeMedia(largeVideo, 'video', 'original.mp4', { videoStartSeconds: 45 });
        assert.deepEqual(approvedOriginal.video.frames.map(frame => frame.atSeconds), [45, 52.5]);
        assert.ok(approvedOriginal.video.frames.every(frame => frame.base64.startsWith('/9j/')));
        assert.match(approvedOriginal.video.subtitles.text, /MEET AT THE LIBRARY/);
        console.log('Owner approval fetched an uncached 20 MiB native original video and shared only its selected frames and captions.');
        const largeSelection = await stageNativeDocument(largeVideo, 'large-timed-notice.mp4', 'native-large-video-window', client);
        const largeWindow = await callTool({ name: 'wechat_get_media', arguments: {
          ...largeSelection, includeContent: true, output: 'multimodal', extractText: true, videoStartSeconds: 45,
        } }, client);
        assert.equal(largeWindow.structuredContent.byteLength, largeVideo.length);
        assert.deepEqual(largeWindow.structuredContent.frameTimes, [45, 52.5]);
        assert.deepEqual(largeWindow.content.map(part => part.type), ['text', 'image', 'image']);
        assert.match(largeWindow.structuredContent.analysis.subtitles.text, /MEET AT THE LIBRARY/);
        assert.equal(largeWindow.structuredContent.base64, undefined);
        console.log('Read two JPEG frames and overlapping captions from a 20 MiB verified native MP4 cache entry.');
      }
      if (localPdf) {
        const uncachedPdf = syntheticPdf({ padding: 10 * 1024 * 1024 });
        const approvedPage = await approveUncachedLargeMedia(uncachedPdf, 'file', 'uncached-class-notice.pdf', { pdfPage: 1 });
        assert.equal(approvedPage.pdfPreview.pageCount, 1);
        assert.equal(approvedPage.pdfPreview.pages[0].number, 1);
        assert.ok(approvedPage.pdfPreview.pages[0].base64.startsWith('/9j/'));
        console.log('Owner approval fetched an uncached 10 MiB native PDF and shared only its selected JPEG page.');
        if (largePageJpegs) {
          const preview = await callTool({ name: 'wechat_prepare_chat_attachment',
            arguments: { ...largeFixture, pdfPage: 1, pdfPageCount: 2 } }, client);
          const mode = { mimeType: 'application/pdf', delivery: 'model_context', pdfPagePreview: true };
          assert.equal(preview.structuredContent.state, 'awaiting_approval', JSON.stringify(preview.structuredContent));
          for (const [key, value] of Object.entries(mode)) assert.equal(preview.structuredContent[key], value);
          assert.equal(preview._meta.files, undefined);
          const claim = () => callTool({ name: 'wechat_claim_chat_attachment', arguments: { ticket: preview._meta.ticket } }, client);
          assert.equal((await claim()).structuredContent.error, 'owner_confirmation_required');
          const target = new URL(preview._meta.approvalUrl);
          await form(target.pathname + target.search, directSid, { ...directOwner, decision: 'share_chatgpt' });
          const result = await claim();
          assert.deepEqual(result.structuredContent, { state: 'ready', ...mode });
          assert.deepEqual(result.content.map(part => part.type), ['text']);
          const [entry] = result._meta.files;
          assert.equal(entry.base64, undefined);
          assert.deepEqual(entry.pdfPreview, { pageCount: 2, first: 1, nextPage: null,
            pages: largePageJpegs.map((base64, index) => ({ number: index + 1, state: 'ready', base64 })) });
          assert.equal((await claim()).structuredContent.error, 'download_unavailable');
          console.log('Owner-approved PDF card returned two exact JPEG pages from the cached 25 MiB native file.');
        }
        const file = 'wechat-pdf-paged-sample.pdf';
        const asset = await cacheAttachment(file, 'paged-notice.pdf', 'paged-native-pdf');
        const args = { ...asset, includeContent: true };
        const original = await client.callTool({ name: 'wechat_get_media', arguments: { ...args, output: 'multimodal' } });
        assert.ok(!original.isError);
        assert.deepEqual(original.content.map(part => part.type), ['text', 'resource']);
        const expected = await readFile(new URL('./' + file, import.meta.url));
        assert.ok(Buffer.from(original.content[1].resource.blob, 'base64').equals(expected));
        assert.equal(original.structuredContent.pageCount, 3);
        const image = await client.callTool({ name: 'wechat_get_media', arguments: { ...args, output: 'multimodal', pdfPage: 2 } });
        assert.ok(!image.isError);
        assert.deepEqual(image.structuredContent.pdfPage, { number: 2, nextPage: 3 });
        assert.equal(image.structuredContent.analysis.text, undefined);
        assert.equal(image.content[1].type, 'image');
        assert.equal(image.content[1].mimeType, 'image/jpeg');
        const last = await client.callTool({ name: 'wechat_get_media_batch', arguments: {
          messages: [{ ...asset, pdfPage: 3 }], output: 'text',
        } });
        assert.ok(!last.isError);
        const end = last.structuredContent.items[0].selected;
        assert.deepEqual(end.pdfPage, { number: 3, nextPage: null });
        assert.match(end.analysis.text, /MAPLE DESK 935827/i);
        assert.doesNotMatch(end.analysis.text, /BLUE TRIANGLE/i);
        assert.deepEqual(last.content.map(part => part.type), ['text']);
        const group = await client.callTool({ name: 'wechat_get_media', arguments: {
          ...args, output: 'multimodal', extractText: true, pdfPage: 2, pdfPageCount: 2,
        } });
        assert.ok(!group.isError);
        assert.deepEqual(group.structuredContent.pdfPage, { number: 2, nextPage: null });
        assert.deepEqual(group.structuredContent.pdfPages.map(page => [page.number, page.contentIndex]), [[2, 1], [3, 2]]);
        assert.deepEqual(group.content.map(part => part.type), ['text', 'image', 'image']);
        assert.equal(group.content[1].data, image.content[1].data);
        assert.match(group.structuredContent.pdfPages[1].analysis.text, /MAPLE DESK 935827/i);
        console.log('Read the exact native PDF resource, selected JPEG page and final scanned page text.');
        console.log('Read two distinct pages in one call from the same native PDF cache entry.');
      }
      if (localOffice) {
        for (const [kind, expected] of [['doc', /周五交图书借阅表/], ['xls', /C2 3/]]) {
          const asset = await cacheAttachment('wechat-media-sample.' + kind, 'legacy-fixture.' + kind, 'office-fixture-' + kind);
          const parsed = await tool('wechat_get_media', { ...asset, includeContent: true, output: 'text' }, client);
          assert.equal(parsed.contentStatus, 'text_only');
          assert.equal(parsed.analysis.state, 'ready');
          assert.equal(parsed.analysis.method, kind);
          assert.match(parsed.analysis.text, expected);
          assert.equal(parsed.base64, undefined);
        }
        console.log('Read synthetic Word and Excel attachments back through the native media cache.');
      }
      const documentSamples = [['docx', /MAPLE FEN 784931$/], ['xlsx', /STONE WAVE 846529$/], ['txt', /FIR GLASS 509267 🧪$/]];
      if (localOffice) documentSamples.push(['doc', /COPPER HARBOR 728615\n$/], ['xls', /TIDAL DOT 994373$/]);
      const documents = [];
      for (const [kind, expected] of documentSamples) {
        const source = await readFile(new URL('./wechat-document-paged-sample.' + kind + (kind === 'txt' ? '.gz' : ''), import.meta.url));
        const bytes = kind === 'txt' ? gunzipSync(source, { maxOutputLength: 128 * 1024 }) : source;
        const selection = await stageNativeDocument(bytes, 'long-class-notice.' + kind, 'native-long-' + kind, client);
        documents.push({ selection, expected, text: '', next: undefined });
      }
      const context = await client.callTool({ name: 'wechat_prepare_chat_attachments',
        arguments: { files: [...officeOriginals.map(({ selection }) => selection), photo.selection,
          { ...audioFiles[0].selection, speechLanguage: 'zh' }] } });
      assert.equal(context.structuredContent.delivery, 'model_context', JSON.stringify(context.structuredContent));
      assert.equal(context.structuredContent.transcriptCount, 1);
      assert.equal(context._meta.files, undefined);
      const claimOriginals = () => client.callTool({ name: 'wechat_claim_chat_attachment', arguments: { ticket: context._meta.ticket } });
      assert.equal((await claimOriginals()).structuredContent.error, 'owner_confirmation_required');
      const contextApproval = new URL(context._meta.approvalUrl);
      await form(contextApproval.pathname + contextApproval.search, directSid, { ...directOwner, decision: 'share_chatgpt' });
      const originals = await claimOriginals();
      assert.deepEqual(originals.structuredContent, { state: 'ready', fileCount: 4, delivery: 'model_context', includesImages: true, transcriptCount: 1 });
      assert.deepEqual(originals.content.map(part => part.type), ['text']);
      const [word, excel, picture, speech] = originals._meta.files;
      assert.deepEqual([word.mimeType, excel.mimeType, picture.mimeType, speech.mimeType], [officeMimeTypes.docx, officeMimeTypes.xlsx, 'image/png', 'audio/mp4']);
      assert.deepEqual([word, excel, picture].map(item => Buffer.from(item.base64, 'base64')), [...officeOriginals.map(doc => doc.bytes), photo.bytes]);
      assert.equal(speech.base64, undefined);
      if (localMandarin) {
        assert.equal(speech.transcript.state, 'ready');
        assert.match(speech.transcript.text, /蓝色文件夹.*二楼办公室/);
        assert.ok(!originals.content[0].text.includes(speech.transcript.text));
      }
      assert.equal((await claimOriginals()).structuredContent.error, 'download_unavailable');
      console.log('Owner-approved Office and PNG originals and the local speech transcript used the same one-time ChatGPT claim.');
      for (let segment = 0; segment < 7; segment++) {
        const pending = documents.filter(document => document.next !== null);
        if (pending.length === 0) break;
        const batch = await tool('wechat_get_media_batch', { output: 'text', messages: pending.map(document => ({
          ...document.selection, documentCursor: document.next,
        })) }, client);
        for (const [index, document] of pending.entries()) {
          const { analysis, base64 } = batch.items[index].selected;
          assert.equal(base64, undefined);
          assert.equal(analysis.state, 'ready');
          assert.equal(analysis.textPage.startOffset, Array.from(document.text).length);
          document.text += analysis.text;
          document.next = analysis.textPage.nextCursor;
        }
      }
      for (const document of documents) {
        assert.equal(document.next, null);
        assert.ok(document.text.length > 12_000);
        assert.match(document.text, document.expected);
      }
      assert.match(documents[1].text, /BO1 Late worksheet cell RIVER OPAL 261574/);
      if (localOffice) assert.match(documents[4].text, /A1001 Late row LINEN TRAIL 397201/);
      console.log('Read the last segments from the native attachment cache for ' + documentSamples.map(([kind]) => kind.toUpperCase()).join(', ') + '.');
      if (existsSync('/usr/bin/ffmpeg')) {
        for (const [kind, position, marker] of [
          ['docx', { paragraph: 4 }, 'RIVER AMBER 739215'],
          ['xlsx', { sheet: 'Picture plan', cell: 'A13' }, 'ORBIT FIR 473982'],
        ]) {
          const filename = 'wechat-office-image-sample.' + kind;
          const bytes = await readFile(new URL('./' + filename, import.meta.url));
          const asset = await stageNativeDocument(bytes, 'class-pictures.' + kind, 'native-office-pictures-' + kind, client);
          const request = { ...asset, includeContent: true, output: 'multimodal' };
          const first = await client.callTool({ name: 'wechat_get_media', arguments: request });
          assert.ok(!first.isError);
          assert.deepEqual(first.content.map(part => part.type), ['text', 'image', 'image']);
          const officeImagePage = first.structuredContent.analysis.officeImages.nextPage;
          assert.equal(officeImagePage, 2);
          const last = await client.callTool({ name: 'wechat_get_media', arguments: { ...request, officeImagePage } });
          assert.ok(!last.isError);
          assert.deepEqual(last.content.map(part => part.type), ['text', 'image']);
          const { nextPage, items: [image] } = last.structuredContent.analysis.officeImages;
          assert.equal(nextPage, null);
          for (const [key, value] of Object.entries(position)) assert.equal(image[key], value);
          const sample = await client.callTool({ name: 'wechat_test_media_output', arguments: { kind, officeImagePage } });
          assert.equal(last.content[1].data, sample.content[1].data, 'native cached originals must produce the same raster as the fixture');
          if (existsSync('/usr/bin/tesseract')) {
            const both = await client.callTool({ name: 'wechat_get_media', arguments: { ...request, officeImagePage, officeImageOcr: true } });
            assert.equal(both.content[1].data, last.content[1].data);
            assert.ok(both.structuredContent.analysis.officeImages.items[0].ocr.text.includes(marker));
          }
          const firstPageIndexes = first.structuredContent.analysis.officeImages.items.map(item => item.index);
          const draft = await client.callTool({ name: 'wechat_prepare_chat_attachments',
            arguments: { files: firstPageIndexes.map(officeImageIndex => ({ ...asset, officeImageIndex })) } });
          assert.equal(draft.structuredContent.state, 'awaiting_approval');
          const claim = () => client.callTool({ name: 'wechat_claim_chat_attachment', arguments: { ticket: draft._meta.ticket } });
          assert.equal((await claim()).structuredContent.error, 'owner_confirmation_required');
          const approval = new URL(draft._meta.approvalUrl);
          await form(approval.pathname + approval.search, directSid, { ...directOwner, decision: 'share_chatgpt' });
          const released = await claim();
          assert.equal(released.structuredContent.fileCount, 2);
          assert.deepEqual(released._meta.files.map(item => item.base64), first.content.slice(1).map(item => item.data));
          assert.equal((await claim()).structuredContent.error, 'download_unavailable');
        }
        console.log('Read the actual embedded Word and Excel pictures through the native cache, including the last batch.');
      }
      if (localMandarin) {
        const asset = await cacheAttachment('wechat-media-sample-speech-long.mp4', 'long-notice.mp4', 'video-segments-fixture');
        const args = { ...asset, includeContent: true, output: 'text', extractText: true, transcribe: true, speechLanguage: 'zh' };
        const parsed = await tool('wechat_get_media', args, client);
        assert.equal(parsed.analysis.hasAudio, true);
        assert.equal(parsed.analysis.subtitles.state, 'unavailable');
        assert.equal(parsed.transcription, 'ready');
        const first = parsed.analysis.audioTranscript;
        assert.equal(first.method, 'sensevoice');
        assert.match(first.text, /红色笔记本放在讲台/);
        assert.deepEqual(first.segment, { startSeconds: 0, durationSeconds: 45, nextStartSeconds: 45 });
        assert.equal(parsed.base64, undefined);
        const continued = await tool('wechat_get_media', { ...args, speechStartSeconds: first.segment.nextStartSeconds }, client);
        assert.equal(continued.id, parsed.id);
        assert.equal(continued.base64, undefined);
        const last = continued.analysis.audioTranscript;
        assert.equal(last.state, 'ready');
        assert.match(last.text, /学校图书馆集合/);
        assert.equal(last.segment.startSeconds, 45);
        assert.equal(last.segment.nextStartSeconds, null);
        console.log('Read both speech segments from the same MP4 in the native WeChat media cache.');
      }
    } finally { await client.close(); }
  }

  console.log('Passed against the pinned Rust simulator: paginated teacher notices, scoped attachment downloads, PNG/GIF/WAV content, text-only retrieval, protected whitelist, retention, receipt recovery, QR continuity and account isolation.');
} finally {
  await secondaryMcp?.close();
  await mcp?.close();
  for (const server of servers.reverse()) await closeServer(server);
  hub?.close();
  broker?.close();
  for (const { child, finished } of children.reverse()) {
    if (child.exitCode === null && child.signalCode === null) child.kill('SIGTERM');
    if (!await Promise.race([finished.then(() => true), delay(4000).then(() => false)])) child.kill('SIGKILL');
    await finished;
  }
  scenarioDatabase?.close();
  await rm(root, { recursive: true, force: true });
}
