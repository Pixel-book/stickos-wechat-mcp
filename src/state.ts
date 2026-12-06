import Database from 'better-sqlite3';
import { existsSync } from 'node:fs';
import { assertPrivateFile, writeNewPrivateFile } from './config.js';

const fifteenMinutes = 15 * 60_000;
const day = 24 * 60 * 60_000;

export interface Authorization {
  clientId: string;
  redirectUri: string;
  challenge: string;
  resource: string;
  scope: string;
  state?: string;
  clientSendConfirmation?: true;
}

export interface Interaction extends Authorization {
  browserHash: string;
  expires: number;
}

export interface Grant {
  id: string;
  clientId: string;
  resource: string;
  scope: string;
  expires: number;
  revoked: number | null;
}

export interface StoredClient {
  document: string;
  secretHash: string | null;
  approved: number;
}

export interface RefreshEntry {
  grantId: string;
  usedAt: number | null;
}

export class State {
  readonly db: Database.Database;

  constructor(path: string) {
    if (!existsSync(path)) {
      try {
        writeNewPrivateFile(path, '');
      } catch (error) {
        if ((error as NodeJS.ErrnoException).code !== 'EEXIST') throw error;
      }
    }
    assertPrivateFile(path);
    this.db = new Database(path);
    this.db.pragma('journal_mode = WAL');
    this.db.pragma('synchronous = FULL');
    this.db.pragma('foreign_keys = ON');
    this.db.pragma('busy_timeout = 5000');
    this.db.exec(
      "CREATE TABLE IF NOT EXISTS clients (id TEXT PRIMARY KEY, document TEXT NOT NULL, secretHash TEXT, created INTEGER NOT NULL, approved INTEGER DEFAULT 0);" +
      "CREATE TABLE IF NOT EXISTS interactions (id TEXT PRIMARY KEY, document TEXT NOT NULL, expires INTEGER NOT NULL);" +
      "CREATE TABLE IF NOT EXISTS codes (id TEXT PRIMARY KEY, document TEXT NOT NULL, expires INTEGER NOT NULL);" +
      "CREATE TABLE IF NOT EXISTS grants (id TEXT PRIMARY KEY, clientId TEXT NOT NULL, resource TEXT NOT NULL, scope TEXT NOT NULL, expires INTEGER NOT NULL, revoked INTEGER);" +
      "CREATE TABLE IF NOT EXISTS grant_send_confirmations (grantId TEXT PRIMARY KEY REFERENCES grants(id) ON DELETE CASCADE);" +
      "CREATE TABLE IF NOT EXISTS refresh_tokens (id TEXT PRIMARY KEY, grantId TEXT NOT NULL REFERENCES grants(id) ON DELETE CASCADE, usedAt INTEGER);" +
      "CREATE TABLE IF NOT EXISTS used_totp (step INTEGER PRIMARY KEY);" +
      "CREATE TABLE IF NOT EXISTS used_recovery_codes (hash TEXT PRIMARY KEY);" +
      "CREATE TABLE IF NOT EXISTS failures (network TEXT PRIMARY KEY, since INTEGER NOT NULL, count INTEGER NOT NULL, lockedUntil INTEGER NOT NULL);" +
      "CREATE TABLE IF NOT EXISTS request_limits (bucket TEXT PRIMARY KEY, since INTEGER NOT NULL, count INTEGER NOT NULL);" +
      "CREATE TABLE IF NOT EXISTS sends (key TEXT PRIMARY KEY, account TEXT NOT NULL, fingerprint TEXT NOT NULL, created INTEGER NOT NULL);" +
      "CREATE INDEX IF NOT EXISTS sends_per_account ON sends(account, created);",
    );
  }

  transaction<T>(operation: () => T): T {
    return this.db.transaction(operation).immediate();
  }

  close() { this.db.close(); }

  prune(now: number) {
    this.transaction(() => {
      this.db.prepare('DELETE FROM interactions WHERE expires <= ?').run(now);
      this.db.prepare('DELETE FROM codes WHERE expires <= ?').run(now);
      this.db.prepare('DELETE FROM clients WHERE approved = 0 AND created <= ?').run(now - day);
      this.db.prepare('DELETE FROM grants WHERE expires <= ?').run(now);
      this.db.prepare('DELETE FROM failures WHERE since <= ? AND lockedUntil <= ?').run(now - fifteenMinutes, now);
      this.db.prepare('DELETE FROM request_limits WHERE since <= ?').run(now - day);
      this.db.prepare('DELETE FROM used_totp WHERE step < ?').run(Math.floor((now - day) / 30_000));
      this.db.prepare('DELETE FROM sends WHERE created <= ?').run(now - 7 * day);
    });
  }

  getClient(id: string, now: number): StoredClient | undefined {
    return this.db.prepare('SELECT document, secretHash, approved FROM clients WHERE id = ? AND (approved != 0 OR created > ?)')
      .get(id, now - day) as StoredClient | undefined;
  }

  storeClient(id: string, document: string, secretHash: string | null, now: number) {
    this.db.prepare('INSERT INTO clients (id, document, secretHash, created) VALUES (?, ?, ?, ?)').run(id, document, secretHash, now);
  }

  approveClient(id: string) {
    this.db.prepare('UPDATE clients SET approved = 1 WHERE id = ?').run(id);
  }

  storeInteraction(id: string, interaction: Interaction) {
    this.db.prepare('INSERT INTO interactions VALUES (?, ?, ?)').run(id, JSON.stringify(interaction), interaction.expires);
  }

  getInteraction(id: string, now: number): Interaction | undefined {
    const row = this.db.prepare('SELECT document FROM interactions WHERE id = ? AND expires > ?').get(id, now) as { document: string } | undefined;
    return row && JSON.parse(row.document);
  }

  removeInteraction(id: string) {
    this.db.prepare('DELETE FROM interactions WHERE id = ?').run(id);
  }

  storeCode(digest: string, authorization: Authorization, expires: number) {
    this.db.prepare('INSERT INTO codes VALUES (?, ?, ?)').run(digest, JSON.stringify(authorization), expires);
  }

  getCode(digest: string, now: number): Authorization | undefined {
    const row = this.db.prepare('SELECT document FROM codes WHERE id = ? AND expires > ?').get(digest, now) as { document: string } | undefined;
    return row && JSON.parse(row.document);
  }

  removeCode(digest: string) {
    this.db.prepare('DELETE FROM codes WHERE id = ?').run(digest);
  }

  getGrant(id: string): Grant | undefined {
    return this.db.prepare('SELECT * FROM grants WHERE id = ?').get(id) as Grant | undefined;
  }

  storeGrant(grant: Grant, clientSendConfirmation = false) {
    this.db.prepare('INSERT INTO grants VALUES (@id, @clientId, @resource, @scope, @expires, NULL)').run(grant);
    if (clientSendConfirmation) this.db.prepare('INSERT INTO grant_send_confirmations (grantId) VALUES (?)').run(grant.id);
  }

  clientMayConfirmSend(grantId: string, clientId: string, resource: string, now: number): boolean {
    return Boolean(this.db.prepare('SELECT 1 FROM grant_send_confirmations c JOIN grants g ON g.id = c.grantId '
      + 'WHERE g.id = ? AND g.clientId = ? AND g.resource = ? AND g.revoked IS NULL AND g.expires > ?')
      .get(grantId, clientId, resource, now));
  }

  revokeGrant(id: string, now: number) {
    this.db.prepare('UPDATE grants SET revoked = ? WHERE id = ? AND revoked IS NULL').run(now, id);
  }

  storeRefresh(id: string, grantId: string) {
    this.db.prepare('INSERT INTO refresh_tokens VALUES (?, ?, NULL)').run(id, grantId);
  }

  getRefresh(id: string): RefreshEntry | undefined {
    return this.db.prepare('SELECT grantId, usedAt FROM refresh_tokens WHERE id = ?').get(id) as RefreshEntry | undefined;
  }

  useRefresh(id: string, now: number) {
    this.db.prepare('UPDATE refresh_tokens SET usedAt = ? WHERE id = ?').run(now, id);
  }

  consumeTotp(steps: number[]): boolean {
    if (!steps.length || steps.some((step) => this.db.prepare('SELECT step FROM used_totp WHERE step = ?').get(step))) return false;
    const insert = this.db.prepare('INSERT INTO used_totp VALUES (?)');
    for (const step of steps) insert.run(step);
    return true;
  }

  consumeRecovery(hash: string): boolean {
    return this.db.prepare('INSERT OR IGNORE INTO used_recovery_codes VALUES (?)').run(hash).changes === 1;
  }

  lockedUntil(network: string): number {
    const value = this.db.prepare('SELECT lockedUntil FROM failures WHERE network = ?').get(network) as { lockedUntil: number } | undefined;
    return value?.lockedUntil ?? 0;
  }

  recordFailure(network: string, now: number): number {
    const before = this.db.prepare('SELECT since, count, lockedUntil FROM failures WHERE network = ?').get(network) as { since: number; count: number; lockedUntil: number } | undefined;
    const inWindow = before && before.lockedUntil === 0 && now - before.since < fifteenMinutes;
    const count = inWindow ? before.count + 1 : 1;
    const lockedUntil = count >= 5 ? now + fifteenMinutes : 0;
    this.db.prepare('INSERT OR REPLACE INTO failures VALUES (?, ?, ?, ?)').run(network, inWindow ? before.since : now, count, lockedUntil);
    return lockedUntil;
  }

  clearFailures(network: string) {
    this.db.prepare('DELETE FROM failures WHERE network = ?').run(network);
  }

  allowRequest(bucket: string, max: number, window: number, now: number): boolean {
    return this.reserveRequest(bucket, max, window, now) === 'accepted';
  }

  reserveRequest(bucket: string, max: number, window: number, now: number): 'accepted' | { retryAt: number } {
    return this.transaction(() => {
      const previous = this.db.prepare('SELECT since, count FROM request_limits WHERE bucket = ?').get(bucket) as { since: number; count: number } | undefined;
      if (!previous || now - previous.since >= window) {
        this.db.prepare('INSERT OR REPLACE INTO request_limits VALUES (?, ?, 1)').run(bucket, now);
        return 'accepted';
      }
      if (previous.count >= max) return { retryAt: previous.since + window };
      this.db.prepare('UPDATE request_limits SET count = count + 1 WHERE bucket = ?').run(bucket);
      return 'accepted';
    });
  }

  reserveSend(key: string, account: string, fingerprint: string, limit: number, now: number): 'new' | 'repeat' | 'conflict' | { retryAt: number } {
    return this.transaction(() => {
      const existing = this.db.prepare('SELECT fingerprint FROM sends WHERE key = ?').get(key) as { fingerprint: string } | undefined;
      if (existing) return existing.fingerprint === fingerprint ? 'repeat' : 'conflict';
      const earliest = this.db.prepare('SELECT created FROM sends WHERE account = ? AND created > ? ORDER BY created DESC LIMIT 1 OFFSET ?')
        .get(account, now - 60_000, limit - 1) as { created: number } | undefined;
      if (earliest) return { retryAt: earliest.created + 60_000 };
      this.db.prepare('INSERT INTO sends VALUES (?, ?, ?, ?)').run(key, account, fingerprint, now);
      return 'new';
    });
  }
}
