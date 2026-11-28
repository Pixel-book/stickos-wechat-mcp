import { execFile } from 'node:child_process';
import { existsSync, lstatSync } from 'node:fs';
import { promisify } from 'node:util';
import { accountIdSchema, defaultWxTokenPath, writeNewPrivateFile } from './config.js';

async function main() {
  if (!process.stdin.isTTY || !process.stdout.isTTY) throw new Error('请在交互终端签发微信受限令牌');
  const account = accountIdSchema.safeParse(process.argv[2]);
  if (!account.success) throw new Error('用法 npm run wx:token -- <微信小号 Account ID>');
  const file = process.env.MCP_WX_TOKEN_FILE ?? defaultWxTokenPath;
  if (existsSync(file)) throw new Error('令牌文件已存在，请先检查当前令牌');
  const options = ['--json', '--server', 'http://127.0.0.1:6174'];
  const ownerFile = process.env.MCP_WX_OWNER_TOKEN_FILE;
  if (ownerFile) options.push('--token-file', ownerFile);
  if (process.env.MCP_WX_CONFIG) options.push('--config', process.env.MCP_WX_CONFIG);
  const run = promisify(execFile);
  const binary = process.env.MCP_WX_BIN ?? 'wx';
  let command = binary;
  const args = [...options, 'tokens', 'create', 'mcp-hub', '--accounts', account.data,
    '--scopes', 'read', '--scopes', 'media', '--scopes', 'send'];
  if (process.getuid?.() === 0 && ownerFile) {
    const owner = lstatSync(ownerFile);
    if (!owner.isFile() || (owner.mode & 0o777) !== 0o600) {
      throw new Error('wx 管理令牌必须保存在权限为 0600 的普通文件中');
    }
    if (owner.uid !== 0) {
      const { stdout } = await run('/usr/bin/getent', ['passwd', String(owner.uid)],
        { maxBuffer: 4096, timeout: 3000 });
      const [user, , uid, , , home] = stdout.trim().split(':');
      if (!user || !/^[a-z_][a-z0-9_-]*$/.test(user) || uid !== String(owner.uid) || !home?.startsWith('/')) {
        throw new Error('无法识别 wx 管理令牌的属主');
      }
      command = '/usr/sbin/runuser';
      args.unshift('-u', user, '--', '/usr/bin/env', 'HOME=' + home,
        'PATH=' + (process.env.PATH ?? '/usr/bin:/bin'), binary);
    }
  }
  const { stdout } = await run(command, args, { maxBuffer: 64 * 1024, timeout: 15_000, windowsHide: true });
  const result = JSON.parse(stdout);
  if (typeof result.token !== 'string' || !/^[\x21-\x7e]{32,1024}$/.test(result.token)) {
    throw new Error('wx 返回的 Scoped Token 格式不符');
  }
  writeNewPrivateFile(file, result.token + '\n');
  console.log('微信受限令牌已保存在', file);
}

main().catch(() => {
  console.error('签发微信受限令牌失败。请在交互终端检查小号登录状态和令牌文件');
  process.exitCode = 1;
});
