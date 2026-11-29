import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import { once } from 'node:events';
import { mkdtemp, readFile, realpath, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { dirname, join } from 'node:path';
import test from 'node:test';
import { fileURLToPath } from 'node:url';

for (const issuerPath of ['', '/oauth/wechat']) test(`Gemini CLI setup verifies the loopback callback with the ${issuerPath || 'root'} issuer`, { timeout: 10_000 }, async () => {
  const parent = await realpath(tmpdir());
  const profile = await mkdtemp(join(parent, 'stickos-gemini-connect-fixture-'));
  assert.equal(dirname(await realpath(profile)), parent);
  const origin = 'https://mcp.example.test';
  const issuer = origin + issuerPath;
  const resource = origin + '/wechat/mcp';
  const fixturePath = join(profile, 'fixture.mjs');
  let child;
  try {
    await writeFile(join(profile, 'settings.json'), JSON.stringify({ mcpServers: { 'stickos-wechat': { url: resource } } }));
    await writeFile(fixturePath, `
import assert from 'node:assert/strict';
import { appendFileSync } from 'node:fs';
import { readFile, writeFile } from 'node:fs/promises';
import { join } from 'node:path';
const profile = process.env.STICKOS_GEMINI_TEST_PROFILE;
const issuer = ${JSON.stringify(issuer)};
const oauthBase = ${JSON.stringify(origin + (issuerPath || '/oauth'))};
const resource = ${JSON.stringify(resource)};
const expectedScope = 'offline_access wechat:read';
const schedule = globalThis.setTimeout;
const cancel = globalThis.clearTimeout;
const tracked = new Map();
const recordTimer = (action, ms) => appendFileSync(join(profile, 'timers'), action + ' ' + ms + '\\n');
globalThis.setTimeout = (fn, ms, ...args) => {
  const timer = schedule(fn, ms, ...args);
  if (ms === 900_000 || ms === 720_000) {
    tracked.set(timer, ms);
    recordTimer('start', ms);
  }
  return timer;
};
globalThis.clearTimeout = timer => {
  if (tracked.has(timer)) {
    recordTimer('clear', tracked.get(timer));
    tracked.delete(timer);
  }
  return cancel(timer);
};
export class MCPOAuthProvider {
  async discoverOAuthFromMCPServer(url) {
    assert.equal(url, resource);
    return { issuer, authorizationUrl: oauthBase + '/authorize', registrationUrl: oauthBase + '/register',
      tokenUrl: oauthBase + '/token', authorizationResponseIssParameterSupported: true };
  }
  async registerClient(_url, { redirectUri, scopes }) {
    assert.match(redirectUri, /^http:\\/\\/127\\.0\\.0\\.1:\\d+\\/oauth\\/callback$/);
    assert.equal(scopes.join(' '), expectedScope);
    return { client_id: 'synthetic-gemini-client' };
  }
}
export class MCPOAuthTokenStorage {
  getTokenFilePath() { return join(profile, 'credentials.json'); }
  async getCredentials() { return null; }
  async saveToken(name, token, clientId, _tokenUrl, url) {
    assert.equal(name, 'stickos-wechat');
    assert.equal(url, resource);
    assert.equal(clientId, 'synthetic-gemini-client');
    assert.equal(token.scope, expectedScope);
    await writeFile(join(profile, 'verified'), 'synthetic credentials saved');
  }
}
export class McpClient {
  async connect() { assert.equal(await readFile(join(profile, 'verified'), 'utf8'), 'synthetic credentials saved'); }
  async disconnect() {}
  async discoverTools() { return [{ serverToolName: 'wechat_get_connection_status', isReadOnly: true,
    build() { return { async execute() {
      const status = JSON.stringify({ state: 'online', identityVerified: true });
      return { llmContent: [{ text: '<untrusted_context source="mcp">\\n' + status + '\\n</untrusted_context>' }] };
    } }; } }]; }
}
export function generatePKCEParams() { return { state: 'synthetic-state', codeVerifier: 'synthetic-verifier' }; }
export async function openBrowserSecurely() { throw new Error('Synthetic browser launch error'); }
export function buildAuthorizationUrl(flow, pkce, _port, resource) {
  return flow.authorizationUrl + '?' + new URLSearchParams({ redirect_uri: flow.redirectUri, resource, state: pkce.state, code_challenge_method: 'S256' });
}
export async function exchangeCodeForToken(_flow, code, verifier) {
  assert.equal(code, 'a'.repeat(40));
  assert.equal(verifier, 'synthetic-verifier');
  return { access_token: 'synthetic-access', refresh_token: 'synthetic-refresh', expires_in: 3600, token_type: 'Bearer', scope: expectedScope };
}
`);
    child = spawn(process.execPath, [fileURLToPath(new URL('../ops/connect-gemini-cli.mjs', import.meta.url)), fixturePath],
      { env: { ...process.env, STICKOS_GEMINI_TEST_PROFILE: profile }, stdio: ['ignore', 'pipe', 'pipe'] });
    let output = '';
    let stderr = '';
    child.stderr.setEncoding('utf8').on('data', chunk => { stderr += chunk; });
    const done = once(child, 'close');
    const start = await new Promise((resolve, reject) => {
      child.stdout.setEncoding('utf8').on('data', chunk => {
        output += chunk;
        const line = output.split('\n', 1)[0];
        if (!output.includes('\n')) return;
        try { resolve(JSON.parse(line)); } catch (error) { reject(error); }
      });
      child.once('error', reject);
      child.once('close', () => reject(new Error(stderr || 'Gemini setup exited before the callback')));
    });
    assert.equal(start.status, 'awaiting_owner_totp');
    assert.equal(start.expiresInSeconds, 900);
    assert.equal(start.callbackWindowSeconds, 720);
    const opening = await fetch(start.setupUrl, { redirect: 'manual' });
    assert.equal(opening.status, 303);
    assert.equal((await fetch(start.setupUrl, { redirect: 'manual' })).status, 303);
    assert.equal(await readFile(join(profile, 'timers'), 'utf8'), 'start 900000\nclear 900000\nstart 720000\n');
    const authorization = new URL(opening.headers.get('location'));
    assert.equal(authorization.origin, origin);
    assert.equal(authorization.pathname, (issuerPath || '/oauth') + '/authorize');
    const callback = new URL(authorization.searchParams.get('redirect_uri'));
    assert.equal(callback.hostname, '127.0.0.1');
    callback.search = new URLSearchParams({ state: 'wrong-state', iss: issuer, code: 'a'.repeat(40) });
    assert.equal((await fetch(callback)).status, 400);
    callback.searchParams.set('state', authorization.searchParams.get('state'));
    callback.searchParams.set('iss', 'https://other.example');
    assert.equal((await fetch(callback)).status, 400);
    await assert.rejects(readFile(join(profile, 'verified')), { code: 'ENOENT' });
    callback.searchParams.set('iss', issuer);
    const accepted = await fetch(callback, { redirect: 'manual' });
    assert.equal(accepted.status, 303);
    assert.equal(accepted.headers.get('location'), '/result');
    assert.equal((await fetch(new URL('/result', callback))).status, 200);
    assert.deepEqual(await done, [0, null]);
    assert.match(await readFile(join(profile, 'timers'), 'utf8'), /clear 720000\n$/);
    assert.deepEqual(JSON.parse(output.trim().split('\n').at(-1)), { status: 'connected', tool: 'wechat_get_connection_status',
      wechatOnline: true, identityVerified: true });
    assert.match(stderr, /browser_open_failed/);
    assert.doesNotMatch(output + stderr, /synthetic-access|synthetic-refresh|synthetic-verifier/);
  } finally {
    if (child && child.exitCode === null) child.kill();
    const resolved = await realpath(profile);
    assert.equal(dirname(resolved), parent);
    assert.ok(resolved.startsWith(join(parent, 'stickos-gemini-connect-fixture-')));
    await rm(resolved, { recursive: true, force: true });
  }
});
