import { randomBytes } from 'node:crypto';
import { existsSync } from 'node:fs';
import { stdin, stdout } from 'node:process';
import { createInterface } from 'node:readline/promises';
import { Writable } from 'node:stream';
import QRCode from 'qrcode';
import { authPath, authSchema, writeNewPrivateFile } from './config.js';
import { base32Encode, hashMasterPassword, matchedTotpSteps, newMasterPassword, newRecoveryCode, newToken, recoveryHash } from './credentials.js';

async function main() {
  if (!stdin.isTTY || !stdout.isTTY) throw new Error('请在迷你主机的交互终端运行，不要重定向输出');
  if (existsSync(authPath)) throw new Error('鉴权已初始化，请使用已绑定的验证器或恢复码');
  const secret = base32Encode(randomBytes(20));
  const label = process.env.MCP_AUTH_LABEL ?? 'StickOS MCP Hub';
  const uri = new URL('otpauth://totp/' + encodeURIComponent(label) + ':owner');
  uri.search = new URLSearchParams({ secret, issuer: label, algorithm: 'SHA1', digits: '6', period: '30' }).toString();
  const password = newMasterPassword();
  const codes = Array.from({ length: 8 }, newRecoveryCode);

  console.log(await QRCode.toString(uri.href, { type: 'terminal', small: true }));
  console.log('绑定链接', uri.href);
  console.log('手动录入密钥', secret);
  console.log('备用主口令', password);
  console.log('请保存以下 8 个一次性恢复码');
  for (const code of codes) console.log(code);

  const terminal = createInterface({ input: stdin, terminal: true, output: new Writable({
    write(_chunk, _encoding, callback) { callback(); },
  }) });
  try {
    for (;;) {
      const answer = terminal.question('');
      stdout.write('\n请输入验证器当前的 6 位动态码 ');
      const code = (await answer).trim();
      stdout.write('\n');
      if (matchedTotpSteps(secret, code, Date.now()).length) break;
      stdout.write('动态码未通过。请查看同一条验证器记录，等下一组 6 位数字出现后重试。\n');
    }
  } finally {
    terminal.close();
  }
  const auth = authSchema.parse({
    version: 1, totpSecret: secret, tokenSecret: newToken(),
    masterPasswordHash: hashMasterPassword(password), requireMasterPassword: process.argv.includes('--require-master'),
    recoveryCodeHashes: codes.map(recoveryHash),
  });
  writeNewPrivateFile(authPath, JSON.stringify(auth, null, 2) + '\n');
  console.log('已绑定验证器，鉴权配置写入', authPath);
}

main().catch((error: unknown) => {
  console.error(typeof error === 'object' && error && 'code' in error
    ? '鉴权配置写入失败，请检查目录权限或是否已初始化' : error instanceof Error ? error.message : '初始化失败');
  process.exitCode = 1;
});
