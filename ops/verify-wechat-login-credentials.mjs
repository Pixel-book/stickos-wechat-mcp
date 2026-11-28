import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import { once } from 'node:events';
import { mkdtemp, readFile, readdir, rm, stat } from 'node:fs/promises';
import { createServer } from 'node:http';
import { tmpdir } from 'node:os';
import { dirname, join, resolve } from 'node:path';
import { createInterface } from 'node:readline';
import { fileURLToPath } from 'node:url';
import QRCode from 'qrcode';
import { credentialDirectory, readBearer, writeNewPrivateFile } from '../dist/config.js';

assert.equal(process.platform, 'linux');
assert.notEqual(process.getuid(), 0);
assert.equal(process.env.MCP_HUB_SYSTEMD_CREDENTIALS, '1');
const credentialMount = process.env.CREDENTIALS_DIRECTORY;
assert.equal(dirname(credentialMount), '/run/credentials');
const isolation = await readFile('/proc/net/route', 'utf8');
assert.equal(isolation.trim().split('\n').length, 1, 'Use a systemd test unit with PrivateNetwork=yes');
const credentialModes = (await readdir(credentialMount)).sort();
assert.deepEqual(credentialModes, ['wx-login-portal.token', 'wx-login-primary-login.token',
  'wx-login-primary-read.token', 'wx-login-state.key']);
for (const name of credentialModes) {
  const file = await stat(join(credentialMount, name));
  assert.ok(file.isFile() && [0o400, 0o440].includes(file.mode & 0o777));
}

const names = Object.fromEntries(credentialModes.map(name => [name, join(credentialDirectory, name)]));
const portalToken = readBearer(names['wx-login-portal.token']);
const loginToken = readBearer(names['wx-login-primary-login.token']);
const readToken = readBearer(names['wx-login-primary-read.token']);
assert.equal(new Set([portalToken, loginToken, readToken]).size, 3);
const parent = resolve(tmpdir());
const root = await mkdtemp(join(parent, 'stickos-sealed-login-'));
assert.equal(dirname(root), parent);
const stateDir = join(root, 'state');
const children = [];
const account = 'sealed-operator-fixture';
const id = 'synthetic-sealed-login-operation';
const qr = await QRCode.toBuffer('synthetic sealed login QR fixture');
let creates = 0;
let authenticated = true;
const operation = { id, accountId: account, kind: 'login', state: 'awaiting_scan',
  result: { expiresAt: Date.now() + 100_000, qrAvailable: true, qrGeneration: 1 } };
const native = createServer((req, res) => {
  const accountPath = '/v1/accounts/' + account;
  const isStatus = req.method === 'GET' && req.url === accountPath;
  const expected = isStatus ? readToken : loginToken;
  if (req.headers.authorization !== 'Bearer ' + expected) return res.writeHead(403).end('{}');
  res.setHeader('Content-Type', 'application/json');
  if (isStatus) return res.end(JSON.stringify({ id: account, authenticated, connection: authenticated ? 'online' : 'disconnected' }));
  if (req.method === 'POST' && req.url === accountPath + '/login-attempts') {
    if (!req.headers['idempotency-key']) return res.writeHead(400).end('{}');
    creates++;
    req.resume();
    return res.writeHead(202).end(JSON.stringify(operation));
  }
  if (req.method === 'GET' && req.url === accountPath + '/login-attempts/' + id) return res.end(JSON.stringify(operation));
  if (req.method === 'GET' && req.url === accountPath + '/login-attempts/' + id + '/qr?generation=1') {
    return res.writeHead(200, { 'Content-Type': 'image/png' }).end(qr);
  }
  return res.writeHead(404).end('{}');
});

async function bind(server) {
  server.listen(0, '127.0.0.1');
  await once(server, 'listening');
  return server.address().port;
}

async function stop({ child, closed }) {
  if (child.exitCode === null && child.signalCode === null) child.kill('SIGTERM');
  return closed;
}

try {
  const nativePort = await bind(native);
  const reservation = createServer();
  const port = await bind(reservation);
  await new Promise(resolve => reservation.close(resolve));
  const config = { port, nativeEndpoint: 'http://127.0.0.1:' + nativePort + '/v1', stateDir,
    stateKeyFile: names['wx-login-state.key'], accessTokenFile: names['wx-login-portal.token'], accounts: [{
      id: account, readTokenFile: names['wx-login-primary-read.token'], loginTokenFile: names['wx-login-primary-login.token'],
    }] };
  const script = fileURLToPath(new URL('../dist/wechat-login.js', import.meta.url));
  function launch(config, label) {
    const configPath = join(root, label + '.json');
    writeNewPrivateFile(configPath, JSON.stringify(config));
    const child = spawn(process.execPath, [script], { stdio: ['ignore', 'pipe', 'pipe'],
      env: { ...process.env, MCP_WX_LOGIN_CONFIG: configPath } });
    const handle = { child, closed: once(child, 'close') };
    children.push(handle);
    child.stderr.resume();
    return handle;
  }
  async function online(label) {
    const handle = launch(config, label);
    const lines = createInterface({ input: handle.child.stdout });
    try {
      const [message] = await Promise.race([once(lines, 'line', { signal: AbortSignal.timeout(8_000) }),
        handle.closed.then(() => { throw new Error('The sealed login operator did not start'); })]);
      assert.equal(message, '微信登录代理已在回环地址启动');
    } finally { lines.close(); handle.child.stdout.resume(); }
    return handle;
  }
  const base = 'http://127.0.0.1:' + port + '/accounts/' + account + '/login-attempts';
  const request = (suffix = '', method = 'GET', token = portalToken) => fetch(base + suffix, { method,
    headers: { Authorization: 'Bearer ' + token, Connection: 'close' }, signal: AbortSignal.timeout(4_000) });
  const first = await online('first');
  assert.equal((await request('', 'GET', 'unauthorized-fixture')).status, 401);
  assert.equal((await request('', 'GET', loginToken)).status, 401);
  assert.equal((await request('', 'POST')).status, 409);
  assert.equal(creates, 0);
  authenticated = false;
  const began = await request('', 'POST');
  assert.equal(began.status, 202);
  const initial = await began.json();
  assert.equal(initial.id, id);
  assert.equal(initial.state, 'awaiting_scan');
  const qrPath = '/' + id + '/qr?generation=1';
  assert.deepEqual(Buffer.from(await (await request(qrPath)).arrayBuffer()), qr);
  assert.equal((await stop(first))[0], 0);

  const restarted = await online('restart');
  assert.deepEqual(await (await request()).json(), initial);
  assert.deepEqual(Buffer.from(await (await request(qrPath)).arrayBuffer()), qr);
  assert.equal(creates, 1);
  assert.equal((await stop(restarted))[0], 0);
  const files = await readdir(stateDir);
  assert.equal(files.length, 1, 'Only the per-account state directory should be stored here');
  const state = await readFile(join(stateDir, files[0], 'wechat.db'));
  assert.equal(state.includes(qr), false);
  assert.equal(state.includes(id), false);
  assert.equal(state.includes(portalToken), false);

  const missing = launch({ ...config, stateKeyFile: join(credentialDirectory, 'test-missing-state.key') }, 'missing-key');
  missing.child.stdout.resume();
  const failed = await Promise.race([missing.closed, once(missing.child, 'exit', { signal: AbortSignal.timeout(8_000) })]);
  assert.equal(failed[0], 1);
  assert.equal((await readdir(stateDir)).length, 1);
  assert.equal(await request().then(() => false, () => true), true, 'A missing state key must not leave a listener');
  console.log('Sealed login operator verified under systemd. Role separation, restart continuity, absent plaintext key and fail-closed startup passed.');
} finally {
  await Promise.all(children.map(stop));
  native.close();
  native.closeAllConnections();
  await rm(root, { recursive: true, force: true });
}
