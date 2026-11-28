import { existsSync, realpathSync } from 'node:fs';
import { createServer } from 'node:http';
import { dirname, join, resolve } from 'node:path';
import { pathToFileURL } from 'node:url';
import express from 'express';
import { z } from 'zod';
import { accountIdSchema, ensurePrivateDirectory, isSystemdCredentialPath, loopbackEndpoint, pathSchema, readBearer,
  readPrivateFile, writeNewPrivateFile } from './config.js';
import { matchesSecret, newToken } from './credentials.js';
import { record, WxApi, WxApiError } from './wechat-api.js';
import { validNativeId } from './wechat-account.js';
import type { WxAccount } from './wechat-account.js';
import type { WxManagementConfig } from './config.js';
import { WxVault } from './wechat-vault.js';

export type LoginPhase = 'preparing' | 'awaiting_scan' | 'awaiting_approval' | 'online' | 'qr_expired' | 'login_error';
type LoginMethod = 'auto' | 'saved-device';
export interface LoginStatus {
  id: string;
  state: LoginPhase;
  expiresAt: number;
  qrAvailable: boolean;
  generation?: number;
}
const loginWindow = 120_000;
const brokerHour = 60 * 60_000;
const brokerCooldown = 45_000;
const brokerReplayDelay = 5000;
const brokerHistory = 15 * 60_000;
const brokerStateKey = 'loginProgress';
const automaticLoginLimit = 1;
const automaticLoginCounter = 'automaticLoginAttempts';
const png = Buffer.from([137, 80, 78, 71, 13, 10, 26, 10]);
const active = new Set<LoginPhase>(['preparing', 'awaiting_scan', 'awaiting_approval']);

function expiry(value: unknown, fallback: number) {
  if (typeof value === 'number' && Number.isFinite(value)) return value < 1e12 ? value * 1000 : value;
  if (typeof value === 'string' && Number.isFinite(Date.parse(value))) return Date.parse(value);
  return fallback;
}

function loginStatus(raw: unknown, deadline: number, now: number): LoginStatus {
  const op = record(raw);
  if (!validNativeId(op.id)) throw new Error('Invalid login operation');
  const result = record(op.result);
  const expiresAt = Math.min(deadline, expiry(result.expiresAt, deadline));
  const timeExpired = expiresAt <= now;
  const state = op.state === 'succeeded' || op.state === 'online' ? 'online'
    : timeExpired || op.state === 'expired' ? 'qr_expired'
      : op.state === 'awaiting_scan' || op.state === 'awaiting_approval' ? op.state
        : ['queued', 'pending', 'running', 'preparing', 'started', 'starting', 'connecting', 'resuming'].includes(String(op.state))
          ? 'preparing' : 'login_error';
  const generation = typeof result.qrGeneration === 'number' && Number.isSafeInteger(result.qrGeneration)
    ? result.qrGeneration : undefined;
  return { id: op.id, state, expiresAt, qrAvailable: state === 'awaiting_scan' && result.qrAvailable === true, generation };
}

function wire(status: LoginStatus) {
  return { id: status.id, state: status.state,
    result: { expiresAt: status.expiresAt, qrAvailable: status.qrAvailable, qrGeneration: status.generation } };
}

function sameLogin(previous: LoginStatus, latest: LoginStatus) {
  return previous.id === latest.id && previous.state === latest.state && previous.expiresAt === latest.expiresAt
    && previous.generation === latest.generation && previous.qrAvailable === latest.qrAvailable;
}

export class WxLogin {
  private readonly attempts = new Map<string, LoginStatus>();
  private readonly clients = new Map<string, WxApi>();
  private readonly stop = new AbortController();

  constructor(readonly config: WxManagementConfig['loginBroker'], private readonly now: () => number) {}

  private client(account: WxAccount) {
    if (!this.config) throw new Error('Login operator is unavailable');
    const known = this.clients.get(account.id);
    if (known) return known;
    const client = new WxApi(this.config.endpoint, account.id, this.config.tokenFile);
    this.clients.set(account.id, client);
    return client;
  }

  private remember(account: WxAccount, attempt: LoginStatus) {
    if (this.stop.signal.aborted) return;
    const previous = this.attempts.get(account.id);
    this.attempts.set(account.id, attempt);
    const qrReady = attempt.qrAvailable && (!previous?.qrAvailable || previous.generation !== attempt.generation);
    if (previous?.id !== attempt.id || previous.state !== attempt.state || qrReady) {
      const time = this.now();
      const suffix = attempt.qrAvailable ? ':qr:' + (attempt.generation ?? 0) : '';
      account.vault.addEvent('login:' + attempt.id + ':' + attempt.state + suffix,
        { kind: 'login', state: attempt.state, time, ...(attempt.qrAvailable ? { validUntil: attempt.expiresAt } : {}) }, time);
    }
    return attempt;
  }

  current(account: WxAccount) { return this.attempts.get(account.id); }

  close() { this.stop.abort(); }

  async status(account: WxAccount) {
    if (!this.config || this.stop.signal.aborted) return;
    const previous = this.current(account);
    if (previous && active.has(previous.state) && previous.expiresAt <= this.now()) {
      return this.remember(account, { ...previous, state: 'qr_expired', qrAvailable: false });
    }
    try {
      const options = { signal: this.stop.signal };
      let op;
      try { op = await this.client(account).json('/login-attempts', options); }
      catch (error) {
        if (!(error instanceof WxApiError) || error.status !== 404 || !previous || !active.has(previous.state)) throw error;
        op = await this.client(account).json('/login-attempts/' + encodeURIComponent(previous.id), options);
      }
      const latest = this.current(account);
      if (latest !== previous) return latest;
      const moment = this.now();
      const deadline = previous && previous.id === record(op).id ? previous.expiresAt : moment + loginWindow;
      return this.remember(account, loginStatus(op, deadline, moment));
    } catch {
      if (!previous || this.stop.signal.aborted) return;
      const latest = this.current(account);
      return latest === previous ? this.remember(account, { ...previous, qrAvailable: false }) : latest;
    }
  }

  async prepare(account: WxAccount, { method = 'auto', authorized, signal }: {
    method?: LoginMethod; authorized?: () => boolean; signal?: AbortSignal;
  } = {}) {
    if (!this.config || this.stop.signal.aborted) return 'operator_unavailable';
    const permitted = () => !signal?.aborted && !this.stop.signal.aborted && (!authorized || authorized());
    if (!permitted()) return 'login_authorization_expired';
    const verified = await account.check(method === 'saved-device');
    if (method === 'saved-device' && !verified) return 'login_account_unverified';
    if (account.status().state !== 'login_required') return 'login_not_needed';
    const current = await this.status(account);
    if (!permitted()) return 'login_authorization_expired';
    if (current && active.has(current.state)) return 'login_pending';
    if (this.config.autoPrepare && !this.automaticPreparationPaused(account)) {
      account.vault.setMeta(automaticLoginCounter, automaticLoginLimit);
    }
    try {
      const path = method === 'saved-device' ? '/login-attempts/saved-device' : '/login-attempts';
      const result = await this.client(account).json(path, { body: {},
        signal: signal ? AbortSignal.any([this.stop.signal, signal]) : this.stop.signal });
      const attempt = loginStatus(result, this.now() + loginWindow, this.now());
      this.remember(account, attempt);
      return 'login_started';
    } catch (error) {
      if (error instanceof WxApiError) {
        if (error.code === 'login_not_needed' || error.code === 'login_pending') return error.code;
        if (error.status === 429) return 'login_rate_limited';
      }
      return 'login_retry_later';
    }
  }

  async prepareAutomatically(account: WxAccount) {
    if (!this.config?.autoPrepare || this.stop.signal.aborted) return;
    const attempts = account.vault.getMeta<number>(automaticLoginCounter) ?? 0;
    const connection = account.status();
    if (connection.state === 'online' && connection.identityVerified) {
      if (attempts) account.vault.setMeta(automaticLoginCounter, 0);
      return;
    }
    if (connection.state !== 'login_required' || !connection.identityVerified || attempts >= automaticLoginLimit) return;
    const existing = await this.status(account);
    if (this.stop.signal.aborted || this.automaticPreparationPaused(account) || (existing && active.has(existing.state))) return;
    const time = this.now();
    account.vault.setMeta(automaticLoginCounter, attempts + 1);
    await this.prepare(account, { method: 'saved-device' });
    if (!this.stop.signal.aborted && attempts + 1 === automaticLoginLimit) {
      account.vault.addEvent('auto-login-paused:' + time, { kind: 'connection', state: 'auto_login_paused', time }, this.now());
    }
  }

  automaticPreparationPaused(account: WxAccount) {
    return Boolean(this.config?.autoPrepare
      && (account.vault.getMeta<number>(automaticLoginCounter) ?? 0) >= automaticLoginLimit);
  }

  async qr(account: WxAccount) {
    const status = await this.status(account);
    if (!status?.qrAvailable || status.expiresAt <= this.now() || !this.config) return;
    const image = await this.client(account).bytes('/login-attempts/' + encodeURIComponent(status.id) + '/qr',
      192 * 1024, this.stop.signal, { generation: status.generation });
    const latest = this.current(account);
    if (latest && sameLogin(status, latest) && image.type === 'image/png' && image.bytes.subarray(0, 8).equals(png)
      && status.expiresAt > this.now()) return image.bytes;
  }
}

function brokerStateDir(config: { accessTokenFile: string; stateDir?: string }) {
  return config.stateDir ?? join(dirname(config.accessTokenFile), 'login-state');
}

function brokerTokenFiles(config: { accessTokenFile: string; accounts: { readTokenFile: string; loginTokenFile: string }[] }) {
  return [config.accessTokenFile, ...config.accounts.flatMap(({ readTokenFile, loginTokenFile }) => [readTokenFile, loginTokenFile])];
}

export const loginBrokerSchema = z.strictObject({
  port: z.number().int().min(1024).max(65535),
  nativeEndpoint: loopbackEndpoint,
  accessTokenFile: pathSchema,
  stateDir: pathSchema.optional(),
  stateKeyFile: pathSchema.optional(),
  accounts: z.array(z.strictObject({ id: accountIdSchema, readTokenFile: pathSchema, loginTokenFile: pathSchema })).min(1).max(12),
}).superRefine((v, context) => {
  const key = v.stateKeyFile ?? join(brokerStateDir(v), 'login-state.key');
  const secretPaths = [...brokerTokenFiles(v), key].map(file => resolve(file));
  if (new Set(v.accounts.map((v) => v.id)).size !== v.accounts.length
    || new Set(secretPaths).size !== secretPaths.length) {
    context.addIssue({ code: 'custom', message: '登录代理须使用独立的账号凭据和状态密钥' });
  }
});

interface BrokerAttempt { key: string; deadline: number; method?: LoginMethod; triedAt?: number; status?: LoginStatus; }
interface BrokerProgress { starts: number[]; attempt?: BrokerAttempt; }
interface BrokerAccount {
  id: string;
  reader: WxApi;
  login: WxApi;
  vault: WxVault;
  progress: BrokerProgress;
  busy: boolean;
}

export function createLoginBroker(config: z.infer<typeof loginBrokerSchema>, now = Date.now) {
  const directory = brokerStateDir(config);
  const keyFile = config.stateKeyFile ?? join(directory, 'login-state.key');
  if (process.env.MCP_HUB_SYSTEMD_CREDENTIALS === '1'
    && (!config.stateKeyFile || ![...brokerTokenFiles(config), keyFile].every(isSystemdCredentialPath))) {
    throw new Error('扫码代理需配置 systemd 加密凭据和独立状态密钥');
  }
  const token = readBearer(config.accessTokenFile);
  ensurePrivateDirectory(directory);
  if (!config.stateKeyFile) {
    try { writeNewPrivateFile(keyFile, newToken() + '\n'); }
    catch (error) { if ((error as NodeJS.ErrnoException).code !== 'EEXIST') throw error; }
  }
  const app = express();
  const entries = new Map<string, BrokerAccount>();
  const stop = new AbortController();
  const options = { signal: stop.signal };

  function save(account: BrokerAccount, progress: BrokerProgress) {
    if (stop.signal.aborted) return;
    account.vault.setMeta(brokerStateKey, progress);
    account.progress = progress;
  }

  function trim(account: BrokerAccount, time: number) {
    const { starts, attempt } = account.progress;
    const recent = starts.filter(stamp => time - stamp < brokerHour);
    if (recent.length !== starts.length || (attempt && attempt.deadline + brokerHistory <= time)) {
      save(account, { starts: recent, attempt: attempt && attempt.deadline + brokerHistory > time ? attempt : undefined });
    }
  }

  try {
    for (const a of config.accounts) {
      const reader = new WxApi(config.nativeEndpoint, a.id, a.readTokenFile);
      const login = new WxApi(config.nativeEndpoint, a.id, a.loginTokenFile);
      const vault = new WxVault(directory, keyFile, 'login-broker:' + config.nativeEndpoint + ':' + a.id, now());
      const account: BrokerAccount = { id: a.id, reader, login, vault, progress: { starts: [] }, busy: false };
      entries.set(a.id, account);
      account.progress = vault.getMeta<BrokerProgress>(brokerStateKey) ?? account.progress;
      trim(account, now());
    }
  } catch (error) {
    for (const account of entries.values()) account.vault.close();
    throw error;
  }

  function nativeStatus(account: BrokerAccount, raw: unknown, deadline: number, method: LoginMethod, expectedId?: string) {
    const op = record(raw);
    if (op.accountId !== account.id || op.kind !== 'login' || (expectedId && op.id !== expectedId)) {
      throw new Error('Unexpected native login operation');
    }
    const status = loginStatus(op, deadline, now());
    return method === 'saved-device' && status.state === 'awaiting_scan'
      ? { ...status, state: 'login_error' as const, qrAvailable: false } : status;
  }

  async function refresh(account: BrokerAccount) {
    trim(account, now());
    const attempt = account.progress.attempt;
    const previous = attempt?.status;
    if (!attempt || !previous || !active.has(previous.state)) return previous;
    const deadline = Math.min(attempt.deadline, previous.expiresAt);
    let latest: LoginStatus;
    if (deadline <= now()) latest = { ...previous, state: 'qr_expired', qrAvailable: false };
    else {
      try {
        const op = await account.login.json('/login-attempts/' + encodeURIComponent(previous.id), options);
        latest = nativeStatus(account, op, deadline, attempt.method ?? 'auto', previous.id);
      } catch (error) {
        if (!(error instanceof WxApiError) || error.status !== 404) throw error;
        latest = { ...previous, state: 'login_error', qrAvailable: false };
      }
    }
    if (account.progress.attempt !== attempt) return account.progress.attempt?.status;
    if (!sameLogin(previous, latest)) save(account, { starts: account.progress.starts, attempt: { ...attempt, status: latest } });
    return latest;
  }

  const cleanup = setInterval(() => {
    try { for (const account of entries.values()) trim(account, now()); }
    catch { console.error('微信登录代理状态清理失败'); }
  }, 60_000);
  cleanup.unref();
  app.disable('x-powered-by');
  app.use((req, res, next) => {
    res.set({ 'Cache-Control': 'no-store', 'X-Content-Type-Options': 'nosniff' });
    if (req.socket.remoteAddress !== '127.0.0.1' || req.get('host') !== '127.0.0.1:' + config.port
      || !matchesSecret(req.get('authorization') ?? '', 'Bearer ' + token)) return res.sendStatus(401);
    if (stop.signal.aborted) return res.sendStatus(503);
    next();
  });
  app.post(['/accounts/:account/login-attempts', '/accounts/:account/login-attempts/saved-device'], async (req, res) => {
    const account = typeof req.params.account === 'string' ? entries.get(req.params.account) : undefined;
    if (!account) return res.sendStatus(404);
    if (account.busy) return res.status(409).json({ error: 'login_pending' });
    const method = req.path.endsWith('/saved-device') ? 'saved-device' : 'auto';
    account.busy = true;
    try {
      const existing = await refresh(account);
      const current = record(await account.reader.json('', options));
      if (current.id !== account.id || current.authenticated !== false || current.connection !== 'disconnected') {
        return res.status(409).json({ error: 'login_not_needed' });
      }
      const moment = now();
      if (existing && active.has(existing.state) && existing.expiresAt > moment) return res.json(wire(existing));
      let starts = account.progress.starts;
      let attempt = account.progress.attempt;
      if (!attempt || attempt.status || attempt.deadline <= moment) {
        if (starts.length >= 3 || moment - (starts.at(-1) ?? -Infinity) < brokerCooldown) return res.sendStatus(429);
        attempt = { key: newToken(), deadline: moment + loginWindow, method };
        starts = [...starts, moment];
      } else if ((attempt.method ?? 'auto') !== method) {
        return res.status(409).json({ error: 'login_pending' });
      } else if (moment - (attempt.triedAt ?? -Infinity) < brokerReplayDelay) {
        return res.sendStatus(429);
      }
      attempt = { ...attempt, triedAt: moment };
      save(account, { starts, attempt });
      const created = await account.login.json('/login-attempts', { ...options, key: attempt.key, body: {
        strategy: method, qrRefresh: { mode: 'manual', maxRefreshes: 0 }, allowQr: method === 'auto', timeoutSeconds: 120,
      } });
      const status = nativeStatus(account, created, attempt.deadline, method);
      save(account, { starts: account.progress.starts, attempt: { ...attempt, status } });
      return res.status(202).json(wire(status));
    } catch { return res.sendStatus(502); }
    finally { account.busy = false; }
  });

  app.get(['/accounts/:account/login-attempts', '/accounts/:account/login-attempts/:id'], async (req, res) => {
    const account = typeof req.params.account === 'string' ? entries.get(req.params.account) : undefined;
    if (!account || (req.params.id !== undefined && account.progress.attempt?.status?.id !== req.params.id)) return res.sendStatus(404);
    try {
      const latest = await refresh(account);
      return latest && (req.params.id === undefined || latest.id === req.params.id) ? res.json(wire(latest)) : res.sendStatus(404);
    } catch { return res.sendStatus(502); }
  });

  app.get('/accounts/:account/login-attempts/:id/qr', async (req, res) => {
    const account = entries.get(req.params.account);
    if (!account || account.progress.attempt?.status?.id !== req.params.id) return res.sendStatus(404);
    try {
      const current = await refresh(account);
      if (!current?.qrAvailable || current.id !== req.params.id || current.expiresAt <= now()) return res.sendStatus(404);
      if (String(current.generation ?? '') !== String(req.query.generation ?? '')) return res.sendStatus(409);
      const identity = record(await account.reader.json('', options));
      if (identity.id !== account.id || identity.authenticated !== false) return res.sendStatus(404);
      const image = await account.login.bytes('/login-attempts/' + encodeURIComponent(current.id) + '/qr',
        192 * 1024, options.signal, { generation: current.generation });
      const latest = account.progress.attempt?.status;
      if (!latest || !sameLogin(current, latest) || image.type !== 'image/png' || !image.bytes.subarray(0, 8).equals(png)
        || current.expiresAt <= now() || stop.signal.aborted) return res.sendStatus(404);
      return res.type('image/png').send(image.bytes);
    } catch { return res.sendStatus(404); }
  });
  return { app, close: () => {
    if (stop.signal.aborted) return;
    stop.abort();
    clearInterval(cleanup);
    for (const account of entries.values()) account.vault.close();
  } };
}

const entry = process.argv[1];
if (entry && existsSync(entry) && import.meta.url === pathToFileURL(realpathSync(entry)).href) {
  process.umask(0o077);
  try {
    const path = process.env.MCP_WX_LOGIN_CONFIG;
    if (!path) throw new Error('Missing login broker config');
    const provided = record(JSON.parse(readPrivateFile(path)));
    const config = loginBrokerSchema.parse({ ...provided, stateDir: provided.stateDir ?? process.env.STATE_DIRECTORY });
    const broker = createLoginBroker(config);
    const server = createServer({ requestTimeout: 35_000 }, broker.app);
    server.on('error', () => { broker.close(); console.error('微信登录代理启动失败'); process.exitCode = 1; });
    for (const signal of ['SIGTERM', 'SIGINT'] as const) {
      process.once(signal, () => {
        broker.close();
        server.close();
        server.closeAllConnections();
      });
    }
    server.listen(config.port, '127.0.0.1', () => console.log('微信登录代理已在回环地址启动'));
  } catch { console.error('微信登录代理配置无效'); process.exitCode = 1; }
}
