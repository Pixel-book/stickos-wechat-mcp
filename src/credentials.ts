import { createHash, createHmac, randomBytes, randomInt, scryptSync, timingSafeEqual } from 'node:crypto';

const base32 = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';
const masterAlphabet = 'ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789';
const stepMilliseconds = 30_000;
export const newToken = (size = 32) => randomBytes(size).toString('base64url');
export const sha256 = (value: string) => createHash('sha256').update(value).digest('hex');
export const pkceChallenge = (value: string) => createHash('sha256').update(value).digest('base64url');

export function base32Encode(bytes: Buffer): string {
  let data = 0;
  let bits = 0;
  let result = '';
  for (const byte of bytes) {
    data = (data << 8) | byte;
    bits += 8;
    while (bits >= 5) {
      bits -= 5;
      result += base32[(data >>> bits) & 31];
    }
  }
  if (bits > 0) result += base32[(data << (5 - bits)) & 31];
  return result;
}

function base32Decode(encoded: string): Buffer {
  const bytes = [];
  let data = 0;
  let bits = 0;
  for (const char of encoded) {
    const value = base32.indexOf(char);
    if (value === -1) throw new Error('Base32 密钥格式错误');
    data = (data << 5) | value;
    bits += 5;
    if (bits >= 8) {
      bits -= 8;
      bytes.push((data >>> bits) & 255);
    }
  }
  return Buffer.from(bytes);
}

export function totpAtStep(secret: string, step: number, digits = 6): string {
  const counter = Buffer.alloc(8);
  counter.writeBigUInt64BE(BigInt(step));
  const digest = createHmac('sha1', base32Decode(secret)).update(counter).digest();
  const offset = digest.readUInt8(digest.length - 1) & 15;
  return String((digest.readUInt32BE(offset) & 0x7fffffff) % 10 ** digits).padStart(digits, '0');
}

export function matchesSecret(actual: string, expected: string): boolean {
  const left = Buffer.from(actual);
  const right = Buffer.from(expected);
  return left.length === right.length && timingSafeEqual(left, right);
}

export function matchedTotpSteps(secret: string, code: string, now: number): number[] {
  if (!/^\d{6}$/.test(code)) return [];
  const step = Math.floor(now / stepMilliseconds);
  return [step - 1, step, step + 1].filter((candidate) => candidate >= 0
    && matchesSecret(code, totpAtStep(secret, candidate)));
}

export function newMasterPassword(): string {
  return Array.from({ length: 20 }, () => masterAlphabet[randomInt(masterAlphabet.length)]).join('');
}

export function hashMasterPassword(password: string, salt = randomBytes(16).toString('hex')) {
  return salt + ':' + scryptSync(password, Buffer.from(salt, 'hex'), 32).toString('hex');
}

export function verifyMasterPassword(password: string, stored: string): boolean {
  const salt = stored.split(':')[0];
  return !!salt && password.length <= 100 && matchesSecret(hashMasterPassword(password, salt), stored);
}

export function newRecoveryCode(): string {
  return base32Encode(randomBytes(16)).match(/.{1,5}/g)!.join('-');
}

export function recoveryHash(code: string): string | undefined {
  const normalized = code.trim().toUpperCase().replaceAll('-', '');
  return /^[A-Z2-7]{26}$/.test(normalized) ? sha256(normalized) : undefined;
}
