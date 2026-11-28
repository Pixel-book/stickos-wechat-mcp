import { closeSync, constants, fstatSync, lstatSync, mkdirSync, openSync, readFileSync, writeFileSync, fsyncSync } from 'node:fs';
import { isIP } from 'node:net';
import { homedir } from 'node:os';
import { basename, dirname, isAbsolute, join, resolve } from 'node:path';
import { z } from 'zod';

export const credentialDirectory = join(homedir(), '.config', 'mcp-auth');
export const authPath = process.env.MCP_AUTH_CONFIG ?? join(credentialDirectory, 'auth.json');
export const hubPath = process.env.MCP_HUB_CONFIG ?? join(credentialDirectory, 'hub.json');
export const defaultWxTokenPath = join(credentialDirectory, 'wx.token');

export const pathSchema = z.string().refine(isAbsolute, '需要绝对路径');
const scopeSchema = z.string().regex(/^[A-Za-z0-9:._-]{1,64}$/);
const nameSchema = z.string().regex(/^[a-z][a-z0-9-]{0,39}$/);
export const accountIdSchema = z.string().regex(/^[A-Za-z0-9_][A-Za-z0-9_.-]{0,127}$/);
export const chatIdSchema = z.string().regex(/^[A-Za-z0-9_][A-Za-z0-9_@.-]{0,255}$/);
export const loopbackEndpoint = z.url().refine((value) => {
  const url = new URL(value);
  return url.protocol === 'http:' && url.hostname === '127.0.0.1'
    && !url.username && !url.password && !url.search && !url.hash;
}, '上游必须使用 127.0.0.1 HTTP 地址');
const originSchema = z.url().refine((value) => {
  const url = new URL(value);
  return url.origin === value && (url.protocol === 'https:'
    || (url.protocol === 'http:' && url.hostname === '127.0.0.1'));
}, '使用 HTTPS origin 或本机测试地址');
const tokenSecretSchema = z.string().regex(/^[A-Za-z0-9_-]{43,128}$/)
  .refine((value) => Buffer.from(value, 'base64url').length >= 32);

const wxAccountSchema = z.strictObject({
  accountId: accountIdSchema,
  tokenFile: pathSchema,
  label: z.string().min(1).max(80).optional(),
  remote: z.strictObject({ allowSend: z.boolean().default(false) }).optional(),
});

const wxManagementSchema = z.strictObject({
  dataDir: pathSchema,
  keyFile: pathSchema,
  additionalAccounts: z.array(wxAccountSchema).max(12).default([]),
  pollMs: z.number().int().min(2000).max(60_000).default(10_000),
  loginBroker: z.strictObject({ endpoint: loopbackEndpoint, tokenFile: pathSchema,
    autoPrepare: z.boolean().default(false) }).optional(),
  notifications: z.strictObject({
    endpoint: loopbackEndpoint.refine((value) => new URL(value).origin === value, '通知服务需要回环 origin'),
    tokenFile: pathSchema,
    accountIds: z.array(accountIdSchema).min(1).max(13),
  }).optional(),
  eventWebhooks: z.strictObject({
    callbackOrigins: z.array(z.url().refine(value => {
      const url = new URL(value);
      return value === url.origin && url.protocol === 'https:' && !url.port
        && url.hostname.includes('.') && !url.hostname.endsWith('.') && !isIP(url.hostname);
    }, '使用已授权回调的 HTTPS origin')).max(8),
  }).optional(),
});

export const authSchema = z.strictObject({
  version: z.literal(1),
  totpSecret: z.string().regex(/^[A-Z2-7]{32,128}$/),
  tokenSecret: tokenSecretSchema,
  masterPasswordHash: z.string().regex(/^[a-f0-9]{32}:[a-f0-9]{64}$/),
  requireMasterPassword: z.boolean(),
  recoveryCodeHashes: z.array(z.string().regex(/^[a-f0-9]{64}$/)).length(8),
});
export type AuthConfig = z.infer<typeof authSchema>;

const wechatSchema = z.strictObject({
  accountId: accountIdSchema,
  tokenFile: pathSchema.default(defaultWxTokenPath),
  endpoint: loopbackEndpoint.default('http://127.0.0.1:6174/v1'),
  sendWhitelist: z.array(chatIdSchema).default(['filehelper']),
  sendsPerMinute: z.number().int().min(1).max(60).default(5),
  management: wxManagementSchema.optional(),
}).superRefine((config, context) => {
  if (!config.management) return;
  const accounts = [config, ...config.management.additionalAccounts];
  if (new Set(accounts.map(({ accountId }) => accountId)).size !== accounts.length
    || new Set(accounts.map(({ tokenFile }) => tokenFile)).size !== accounts.length) {
    context.addIssue({ code: 'custom', message: '独立微信账号须配置不同的账号 ID 和 scoped token 文件' });
  }
  const broker = config.management.loginBroker;
  if (broker && [config.management.keyFile, ...accounts.map(account => account.tokenFile)]
    .some(file => resolve(file) === resolve(broker.tokenFile))) {
    context.addIssue({ code: 'custom', message: '扫码代理须使用独立的网关凭据' });
  }
  const notifications = config.management.notifications;
  if (notifications && (new Set(notifications.accountIds).size !== notifications.accountIds.length
    || notifications.accountIds.some(id => !accounts.some(account => account.accountId === id))
    || accounts.some(account => account.tokenFile === notifications.tokenFile)
    || config.management.loginBroker?.tokenFile === notifications.tokenFile
    || config.management.keyFile === notifications.tokenFile)) {
    context.addIssue({ code: 'custom', message: '微信通知须指定本机已配置账号，并使用独立通知凭据' });
  }
});

const upstreamSchema = z.strictObject({
  name: nameSchema.refine((name) => name !== 'wechat', 'wechat 保留给微信服务'),
  label: z.string().min(1).max(100),
  endpoint: loopbackEndpoint,
  scope: scopeSchema,
  bearerTokenFile: pathSchema.optional(),
});

export const hubSchema = z.strictObject({
  publicOrigin: originSchema,
  port: z.number().int().min(1).max(65535).default(6175),
  proxy: z.enum(['direct', 'cloudflare', 'nginx']).default('direct'),
  corsOrigins: z.array(originSchema).default([]),
  clientDiagnosticsUntil: z.iso.datetime().optional(),
  statePath: pathSchema.default(join(credentialDirectory, 'state.db')),
  wechat: wechatSchema.optional(),
  upstreams: z.array(upstreamSchema).default([]),
}).superRefine((config, context) => {
  const names = config.upstreams.map(({ name }) => name);
  const scopes = ['wechat:read', 'wechat:send', 'offline_access', ...config.upstreams.map(({ scope }) => scope)];
  const hasRemoteAccount = config.wechat?.management?.additionalAccounts.some(({ remote }) => remote !== undefined);
  const reserved = hasRemoteAccount && config.upstreams.some(({ scope }) => /^wechat:[a-f0-9]{32}:(?:read|send:[a-f0-9]{16})$/.test(scope));
  if (new Set(names).size !== names.length || new Set(scopes).size !== scopes.length || reserved) {
    context.addIssue({ code: 'custom', message: 'MCP 的名称和 scope 必须唯一' });
  }
  if (!config.wechat && config.upstreams.length === 0) {
    context.addIssue({ code: 'custom', message: '至少配置一个 MCP' });
  }
  if (config.proxy !== 'direct' && !config.publicOrigin.startsWith('https:')) {
    context.addIssue({ code: 'custom', message: '公共入口必须使用 HTTPS' });
  }
});
export type HubConfig = z.infer<typeof hubSchema>;
export type WxConfig = z.infer<typeof wechatSchema>;
export type WxManagementConfig = z.infer<typeof wxManagementSchema>;
export type UpstreamConfig = z.infer<typeof upstreamSchema>;

export function assertPrivateFile(path: string): void {
  const stat = lstatSync(path);
  if (!stat.isFile() || (process.platform !== 'win32'
    && ((stat.mode & 0o777) !== 0o600 || stat.uid !== process.getuid?.()))) {
    throw new Error('私密配置必须是服务账户所有的普通文件，权限为 0600');
  }
}

export function assertPrivateDirectory(path: string): void {
  const info = lstatSync(path);
  if (!info.isDirectory() || (process.platform !== 'win32'
    && (info.uid !== process.getuid?.() || (info.mode & 0o777) !== 0o700))) {
    throw new Error('私密目录须由服务账号持有，权限为 0700');
  }
}

export function ensurePrivateDirectory(path: string): void {
  mkdirSync(path, { mode: 0o700, recursive: true });
  assertPrivateDirectory(path);
}

export function readPrivateFile(path: string): string {
  assertPrivateFile(path);
  return readFileSync(path, 'utf8');
}

export function isSystemdCredentialPath(path: string): boolean {
  return dirname(resolve(path)) === credentialDirectory;
}

export function readSecretFile(path: string): string {
  if (process.env.MCP_HUB_SYSTEMD_CREDENTIALS !== '1' || !isSystemdCredentialPath(path)) {
    return readPrivateFile(path);
  }
  const runtime = process.env.CREDENTIALS_DIRECTORY;
  if (process.platform !== 'linux' || !runtime || dirname(runtime) !== '/run/credentials' || resolve(runtime) !== runtime) {
    throw new Error('systemd 凭据目录不可用');
  }
  const directory = lstatSync(runtime);
  if (!directory.isDirectory() || directory.uid !== 0 || ![0o500, 0o550].includes(directory.mode & 0o777)) {
    throw new Error('systemd 凭据目录权限无效');
  }
  const file = openSync(join(runtime, basename(path)), constants.O_RDONLY | constants.O_NOFOLLOW | constants.O_NONBLOCK);
  try {
    const stat = fstatSync(file);
    const mode = stat.mode & 0o777;
    // systemd 255 exposes root-owned credentials using an ACL for the unit user.
    const privateCredential = (stat.uid === 0 && mode === 0o440) || (stat.uid === process.getuid?.() && mode === 0o400);
    if (!stat.isFile() || !privateCredential) throw new Error('systemd 凭据文件权限无效');
    return readFileSync(file, 'utf8');
  } finally {
    closeSync(file);
  }
}

export function writeNewPrivateFile(path: string, contents: string): void {
  mkdirSync(dirname(path), { recursive: true, mode: 0o700 });
  const file = openSync(path, 'wx', 0o600);
  try {
    writeFileSync(file, contents, { encoding: 'utf8' });
    fsyncSync(file);
  } finally {
    closeSync(file);
  }
}

export function readBearer(path: string): string {
  const token = readSecretFile(path).trim();
  if (!/^[\x21-\x7e]{24,4096}$/.test(token)) {
    throw new Error('Bearer 文件格式错误');
  }
  return token;
}

function parseConfigJson(contents: string): unknown {
  try {
    return JSON.parse(contents);
  } catch {
    throw new Error('鉴权或网关配置的 JSON 格式无效');
  }
}

export function readHubConfig() {
  const config = parseConfigJson(readPrivateFile(hubPath)) as Partial<HubConfig>;
  if (config?.wechat && process.env.SEND_WHITELIST !== undefined) {
    config.wechat.sendWhitelist = process.env.SEND_WHITELIST.split(',').map((item) => item.trim()).filter(Boolean);
  }
  return hubSchema.parse(config);
}

export function readConfig() {
  const hub = readHubConfig();
  return {
    auth: authSchema.parse(parseConfigJson(readSecretFile(authPath))),
    hub,
  };
}
