import { execFile, spawn } from 'node:child_process';
import { chownSync, existsSync, readFileSync, statSync } from 'node:fs';
import { createInterface } from 'node:readline/promises';
import { promisify } from 'node:util';

const app = '/opt/mcp-hub/app';
const wx = '/opt/mcp-hub/wx/node_modules/.bin/wx';
const home = '/var/lib/mcp-hub';
const wxHome = '/var/lib/mcp-wx';
const wxOwnerToken = wxHome + '/profile-store/api-token';
const configDirectory = home + '/.config/mcp-auth';
const account = JSON.parse(readFileSync(configDirectory + '/hub.json', 'utf8')).wechat.accountId;
const scopedToken = configDirectory + '/wx.token';
const wxArguments = ['--server', 'http://127.0.0.1:6174', '--token-file', wxOwnerToken, '--account', account];
const wxEnvironment = ['HOME=' + wxHome, 'PATH=/opt/mcp-hub/runtime/bin:/usr/bin:/bin'];
const runUser = '/usr/sbin/runuser';

async function interactive(command, args, env = process.env) {
  await new Promise((resolve, reject) => {
    const child = spawn(command, args, { env, stdio: 'inherit' });
    child.once('error', reject);
    child.once('exit', (code) => code === 0 ? resolve() : reject(new Error('步骤未完成，退出码 ' + code)));
  });
}

async function getLoginStatus() {
  try {
    const { stdout } = await promisify(execFile)(runUser,
      ['-u', 'mcp-wx', '--', '/usr/bin/env', ...wxEnvironment, wx, '--json', ...wxArguments, 'auth', 'status'],
      { timeout: 3500, maxBuffer: 64 * 1024 });
    return JSON.parse(stdout);
  } catch {
    return {};
  }
}

function showLoginQr() {
  // Give the daemon CLI a terminal for the QR while keeping argv out of a shell.
  const pty = 'import os, pty, sys; sys.exit(os.waitstatus_to_exitcode(pty.spawn(sys.argv[1:])))';
  const command = [runUser, '-u', 'mcp-wx', '--', '/usr/bin/env', ...wxEnvironment,
    wx, ...wxArguments, 'auth', 'login', '--qr'];
  return new Promise((resolve, reject) => {
    const child = execFile('/usr/bin/python3', ['-Bu', '-c', pty, ...command],
      { timeout: 240_000, maxBuffer: 512 * 1024 },
      (error) => error ? reject(new Error('微信扫码未完成，请重新运行此命令继续。')) : resolve());
    child.stdin.end();
    child.stdout.pipe(process.stdout, { end: false });
    child.stderr.pipe(process.stderr, { end: false });
  });
}

async function main() {
  if (!process.stdin.isTTY || !process.stdout.isTTY || process.getuid?.() !== 0 || !/^account-\d+$/.test(account)) {
    throw new Error('请用 SSH 交互终端运行本机小号绑定。');
  }
  const response = await fetch('http://127.0.0.1:6174/health', { signal: AbortSignal.timeout(2000) });
  if (!response.ok) throw new Error('本机 wx 还没就绪。');
  if (!existsSync(scopedToken)) {
    const status = await getLoginStatus();
    if (status.loggedIn !== true && status.connected !== true && status.state !== 'connected') {
      console.log('第一步，用微信小号扫码并在手机确认。请先切换到小号。');
      const input = createInterface({ input: process.stdin, output: process.stdout });
      try { await input.question('准备好后按 Enter 显示微信登录二维码 '); }
      finally { input.close(); }
      await showLoginQr();
    }
    await interactive('/usr/bin/npm', ['--prefix', app, 'run', 'wx:token', '--', account], {
      ...process.env, PATH: '/opt/mcp-hub/runtime/bin:/usr/bin:/bin', HOME: wxHome,
      MCP_WX_BIN: wx, MCP_WX_OWNER_TOKEN_FILE: wxOwnerToken, MCP_WX_TOKEN_FILE: scopedToken,
    });
  }
  const service = statSync(home);
  chownSync(scopedToken, service.uid, service.gid);
  if (!existsSync(configDirectory + '/auth.json')) {
    console.log('第二步，用密码机绑定 StickOS MCP Hub。请保存恢复码并在本终端输入 6 位动态码。');
    await interactive(runUser, ['-u', 'mcp-hub', '--', '/usr/bin/env', 'HOME=' + home,
      '/usr/bin/npm', '--prefix', app, 'run', 'auth:init']);
  }
  console.log('小号绑定、Scoped Token 和 TOTP 初始化完成。');
}

main().catch((error) => {
  console.error(error.message);
  process.exitCode = 1;
});
