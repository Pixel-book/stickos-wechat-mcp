import { createCipheriv, createDecipheriv, createHash, createHmac, hkdfSync, randomBytes } from 'node:crypto';
import { existsSync } from 'node:fs';
import { join } from 'node:path';
import Database from 'better-sqlite3';
import { assertPrivateDirectory, assertPrivateFile, ensurePrivateDirectory, readSecretFile, writeNewPrivateFile } from './config.js';
import { newToken } from './credentials.js';
import type { MessageDay } from './wechat-message-date.js';
import { appMessageKinds, matchesMessageKinds, messageKind } from './wechat-message-kind.js';
import type { MessageKind } from './wechat-message-kind.js';

export const messageLifetime = 7 * 24 * 60 * 60_000;
const draftLifetime = 5 * 60_000;
const pendingDraftByteLimit = 12 * 1024 * 1024;
const pendingAttachmentByteLimit = 32 * 1024 * 1024;
const sealedBytesOverhead = 12 + 16;
const resultLifetime = 24 * 60 * 60_000;
const archiveScanLimit = 256;
const archivePageLimit = 25;
const activeUploadLimit = 64;
const uploadStartGrace = 60_000;
const pendingMessageReadLimit = 256;
const messageRetryDelays = [5_000, 30_000, 120_000];
const readFailureInterval = 10 * 60_000;
const hasRetentionConsent = `EXISTS (SELECT 1 FROM retained_messages consent JOIN rules r ON r.chat_key = m.chat_key
  WHERE consent.id = m.id AND r.retain = 1)`;

export const sendModes = ['disabled', 'approval', 'direct'] as const;
export const revokedSend = { error: 'send_authorization_revoked', message: '本次发送授权已失效。' } as const;

export interface Rule {
  chatId: string;
  listen: boolean;
  retain: boolean;
  send: boolean;
  sendId?: string;
  directSend?: { id: string; since: number };
  updatedAt: number;
  listenSince?: number;
  listenId?: string;
  retainSince?: number;
  retainId?: string;
  failures: number;
  nextCheck: number;
  error?: 'thread_missing' | 'thread_unverified';
}

export function ruleSendMode(rule?: Rule): typeof sendModes[number] {
  if (!rule?.send) return 'disabled';
  return rule.directSend ? 'direct' : 'approval';
}

export interface LocalMessage {
  id: string;
  chatId: string;
  createdAt: string;
  serverId?: string;
  senderId?: string;
  direction?: string;
  type?: number;
  appMessageType?: number;
  body?: string;
}

export interface MessageRead {
  chatId: string;
  messageId: string;
  occurred: number;
  listenId: string;
  retainId?: string;
}

export type PendingMessageRead = MessageRead & { id: string; failures: number };

export interface ObservedRecall {
  chatId: string;
  serverId: string;
  messageId?: string;
  occurred: number;
  listenId: string;
}

export type ArchiveSource = 'retained' | 'recalled';

export interface ArchiveQuery {
  limit: number;
  cursor?: string;
  chatId?: string;
  senderId?: string;
  keyword?: string;
  from?: string;
  to?: string;
  type?: number;
  day?: MessageDay;
  kinds?: MessageKind[];
}

export interface LocalEvent {
  kind: 'message' | 'message_recalled' | 'connection' | 'login' | 'rule_invalid' | 'rule_restored' | 'event_gap';
  time: number;
  chatId?: string;
  messageId?: string;
  messageKind?: MessageKind;
  state?: string;
  validUntil?: number;
}

export type WxWebhookEvent = 'wechat.message.received' | 'wechat.message.recalled' | 'wechat.connection.changed';

export interface WxWebhookSubscription {
  id: string;
  revision: string;
  grantId: string;
  name: WxWebhookEvent;
  chatId?: string;
  listenId?: string;
  callback: string;
  secret: string;
  verifiedUntil: number;
  previousSecret?: { secret: string; until: number };
  started: number;
  after: number;
  expires: number;
  attempts: number;
  retryAt: number;
  initialStatus?: { id: string; time: number; state: string };
  options?: { kinds?: MessageKind[]; batchWindowMs?: number };
  batchDueAt?: number;
  batchThrough?: number;
  lastDelivery?: { state: 'accepted' | 'retrying' | 'failed'; time: number };
}

export type DraftAttachment = {
  name: string;
  mime: string;
  kind: 'image' | 'file';
} & ({ data: string; stored?: undefined } | { data: ''; stored: { byteLength: number; sha256: string } });

export type SendPayload = {
  chatId: string;
  text?: string;
  quoteId?: string;
  attachment?: DraftAttachment;
};

export interface SendDraft {
  id: string;
  grantId: string;
  idempotencyKey: string;
  direct?: true;
  chatReview?: { label: string; sendId: string | null; surface?: 'chat_card' | 'client_reply' | 'mcp_input' };
  nativeKeyScope?: 'grant';
  payload?: SendPayload;
  recipientKey?: string;
  state: 'upload' | 'pending' | 'running' | 'done' | 'denied';
  created: number;
  expires: number;
  result?: object;
}

interface SendBatchEntry { chatId: string; approvalId: string; }
class BatchDraftError extends Error {
  constructor(readonly reason: 'conflict' | 'queue_full') { super('批量草稿无法保存'); }
}

interface RuleRow { chat_key: string; data: Buffer; }
interface EventRow { seq: number; item_key: string; received: number; data: Buffer; }
interface MessageReadRow { id: string; failures: number; data: Buffer; }
interface MessageRow { id: string; received: number; data: Buffer; }
interface ArchiveRow extends MessageRow { position: number; recall?: Buffer; }
interface DraftRow { id: string; created: number; expires: number; state: SendDraft['state']; data: Buffer; }
interface UploadRow { id: string; tries: number; source: Buffer | null; }
interface UnconfirmedUploads { count: number; lastAt: number; }

export const notificationStateKey = 'notifications';
export type NotificationState = 'queued' | 'provider_accepted' | 'delivery_unknown' | 'receipt_unavailable'
  | 'expired' | 'paused' | 'auth_failed' | 'failed';

export interface NotificationProgress {
  after: number;
  nextAt: number;
  pending?: { cursor: number; attempts: number; expiresAt: number };
  receipt?: { id: string; expiresAt: number; nextAt: number; failures: number };
  last?: { state: NotificationState; time: number };
}

function deriveVaultKeys(keyFile: string, salt: Buffer) {
  const saved = readSecretFile(keyFile).trim();
  if (!/^[A-Za-z0-9_-]{43}$/.test(saved)) throw new Error('微信数据密钥格式错误');
  const master = Buffer.from(saved, 'base64url');
  try {
    if (master.length !== 32) throw new Error('微信数据密钥格式错误');
    return {
      encryption: Buffer.from(hkdfSync('sha256', master, salt, 'stickos-wechat-vault-v1', 32)),
      indexKey: Buffer.from(hkdfSync('sha256', master, salt, 'stickos-wechat-index-v1', 32)),
    };
  } finally { master.fill(0); }
}

function vaultIndex(key: Buffer, namespace: string, value: string) {
  return createHmac('sha256', key).update(namespace).update('\0').update(value).digest('hex');
}

function openVaultBytes(key: Buffer, table: string, id: string, data: Buffer) {
  const decipher = createDecipheriv('aes-256-gcm', key, data.subarray(0, 12));
  decipher.setAAD(Buffer.from(table + '\0' + id));
  decipher.setAuthTag(data.subarray(12, sealedBytesOverhead));
  const opened = decipher.update(data.subarray(sealedBytesOverhead));
  decipher.final();
  return opened;
}

export function matchesVaultIdentity(directory: string, keyFile: string, account: string, username: string): boolean | undefined {
  const salt = createHash('sha256').update(account).digest();
  const folder = join(directory, salt.toString('hex'));
  const path = join(folder, 'wechat.db');
  try {
    assertPrivateDirectory(directory);
    assertPrivateDirectory(folder);
    assertPrivateFile(path);
  } catch (error) {
    if ((error as NodeJS.ErrnoException).code === 'ENOENT') return;
    throw error;
  }
  const database = new Database(path, { readonly: true, fileMustExist: true, timeout: 4000 });
  try {
    const row = database.prepare('SELECT data FROM meta WHERE id = ?').get('identity') as { data: Buffer } | undefined;
    if (!row) return;
    const { encryption, indexKey } = deriveVaultKeys(keyFile, salt);
    try {
      const pin: unknown = JSON.parse(openVaultBytes(encryption, 'meta', 'identity', row.data).toString('utf8'));
      if (typeof pin !== 'string' || !/^[a-f0-9]{64}$/.test(pin)) throw new Error('微信账号绑定格式错误');
      return pin === vaultIndex(indexKey, 'identity', username);
    } finally {
      encryption.fill(0);
      indexKey.fill(0);
    }
  } finally { database.close(); }
}

export class WxVault {
  private readonly db: Database.Database;
  private readonly encryption: Buffer;
  private readonly indexKey: Buffer;
  private retentionAt: number;
  private retentionTick: number;

  constructor(directory: string, keyFile: string, account: string, now: number, private readonly elapsed = () => 0) {
    this.retentionAt = now;
    this.retentionTick = this.elapsed();
    const salt = createHash('sha256').update(account).digest();
    const { encryption, indexKey } = deriveVaultKeys(keyFile, salt);
    this.encryption = encryption;
    this.indexKey = indexKey;
    ensurePrivateDirectory(directory);
    const folder = join(directory, salt.toString('hex'));
    ensurePrivateDirectory(folder);
    const path = join(folder, 'wechat.db');
    if (!existsSync(path)) writeNewPrivateFile(path, '');
    assertPrivateFile(path);
    this.db = new Database(path);
    try {
      this.db.pragma('busy_timeout = 4000');
      this.db.pragma('journal_mode = DELETE');
      this.db.pragma('synchronous = FULL');
      this.db.pragma('secure_delete = ON');
      this.db.pragma('temp_store = MEMORY');
      this.db.pragma('auto_vacuum = FULL');
      this.db.pragma('foreign_keys = ON');
      this.db.exec(`
        CREATE TABLE IF NOT EXISTS meta (id TEXT PRIMARY KEY, data BLOB NOT NULL);
        CREATE TABLE IF NOT EXISTS rules (chat_key TEXT PRIMARY KEY, retain INTEGER NOT NULL, data BLOB NOT NULL);
        CREATE TABLE IF NOT EXISTS blocked_recipients (chat_key TEXT PRIMARY KEY);
        CREATE TABLE IF NOT EXISTS events (seq INTEGER PRIMARY KEY AUTOINCREMENT, item_key TEXT NOT NULL UNIQUE, received INTEGER NOT NULL, data BLOB NOT NULL);
        CREATE INDEX IF NOT EXISTS events_received ON events(received);
        CREATE TABLE IF NOT EXISTS event_subscriptions (id TEXT PRIMARY KEY, expires INTEGER NOT NULL, data BLOB NOT NULL);
        CREATE TABLE IF NOT EXISTS pending_message_reads (id TEXT PRIMARY KEY, chat_key TEXT NOT NULL,
          occurred INTEGER NOT NULL, due INTEGER NOT NULL, failures INTEGER NOT NULL, data BLOB NOT NULL);
        CREATE INDEX IF NOT EXISTS message_reads_due ON pending_message_reads(due, occurred);
        CREATE TABLE IF NOT EXISTS messages (id TEXT PRIMARY KEY, chat_key TEXT NOT NULL, received INTEGER NOT NULL, data BLOB NOT NULL);
        CREATE INDEX IF NOT EXISTS messages_received ON messages(received);
        CREATE INDEX IF NOT EXISTS messages_by_chat ON messages(chat_key, received, id);
        CREATE TABLE IF NOT EXISTS retained_messages (id TEXT PRIMARY KEY REFERENCES messages(id) ON DELETE CASCADE);
        CREATE TABLE IF NOT EXISTS recalled_messages (id TEXT PRIMARY KEY REFERENCES messages(id) ON DELETE CASCADE,
          observed INTEGER NOT NULL, data BLOB NOT NULL);
        CREATE INDEX IF NOT EXISTS recalls_by_time ON recalled_messages(observed, id);
        CREATE TABLE IF NOT EXISTS drafts (id TEXT PRIMARY KEY, lookup_key TEXT NOT NULL UNIQUE, fingerprint TEXT NOT NULL,
          created INTEGER NOT NULL, expires INTEGER NOT NULL, state TEXT NOT NULL, data BLOB NOT NULL);
        CREATE INDEX IF NOT EXISTS drafts_expires ON drafts(expires);
        CREATE TABLE IF NOT EXISTS send_batches (id TEXT PRIMARY KEY, fingerprint TEXT NOT NULL, expires INTEGER NOT NULL, data BLOB NOT NULL);
        CREATE INDEX IF NOT EXISTS send_batches_expires ON send_batches(expires);
        CREATE TABLE IF NOT EXISTS draft_attachments (
          draft_id TEXT PRIMARY KEY REFERENCES drafts(id) ON DELETE CASCADE, data BLOB NOT NULL);
        CREATE TRIGGER IF NOT EXISTS release_claimed_attachment AFTER UPDATE OF state ON drafts
        WHEN NEW.state <> 'pending' BEGIN DELETE FROM draft_attachments WHERE draft_id = NEW.id; END;
        CREATE TABLE IF NOT EXISTS upload_cleanup (id TEXT PRIMARY KEY, created INTEGER NOT NULL, due INTEGER NOT NULL,
          tries INTEGER NOT NULL DEFAULT 0, source BLOB);
      `);
      const marker = this.getMeta<string>('format');
      if (marker !== undefined && marker !== 'wechat-vault-1') throw new Error('微信数据版本错误');
      if (marker === undefined) this.setMeta('format', 'wechat-vault-1');
      this.db.transaction(() => {
        this.retentionAt = Math.max(now, this.getMeta<number>('lastCleanup') ?? now);
        this.initializePermissions();
        this.recoverLegacyDrafts(this.retentionTime(now));
        this.revokePendingSends(now, (chatId, draft) => draft.chatReview
          ? !this.chatReviewAllowed(chatId, draft.chatReview) : this.rule(chatId)?.send !== true);
        this.pruneRows(now);
      }).immediate();
    } catch (error) {
      this.db.close();
      throw error;
    }
  }

  close() { this.db.close(); }

  keyed(namespace: string, value: string) {
    return vaultIndex(this.indexKey, namespace, value);
  }

  private seal(table: string, id: string, value: unknown) {
    return this.sealBytes(table, id, Buffer.from(JSON.stringify(value), 'utf8'));
  }

  private sealBytes(table: string, id: string, bytes: Buffer) {
    const nonce = randomBytes(12);
    const cipher = createCipheriv('aes-256-gcm', this.encryption, nonce);
    cipher.setAAD(Buffer.from(table + '\0' + id));
    const encrypted = cipher.update(bytes);
    const tail = cipher.final();
    return Buffer.concat([nonce, cipher.getAuthTag(), encrypted, tail]);
  }

  private open<T>(table: string, id: string, data: Buffer): T {
    return JSON.parse(openVaultBytes(this.encryption, table, id, data).toString('utf8')) as T;
  }

  getMeta<T>(id: string): T | undefined {
    const row = this.db.prepare('SELECT data FROM meta WHERE id = ?').get(id) as { data: Buffer } | undefined;
    return row && this.open<T>('meta', id, row.data);
  }

  setMeta(id: string, value: unknown) {
    this.db.prepare('INSERT OR REPLACE INTO meta VALUES (?, ?)').run(id, this.seal('meta', id, value));
  }

  remoteEnrollment(allowSend?: boolean) {
    const name = 'remoteEnrollment';
    return this.db.transaction(() => {
      const stored = this.getMeta<{ id: string; send?: string }>(name);
      if (allowSend === undefined) {
        if (stored) this.db.prepare('DELETE FROM meta WHERE id = ?').run(name);
        return;
      }
      const id = stored?.id ?? randomBytes(16).toString('hex');
      const send = allowSend ? stored?.send ?? randomBytes(8).toString('hex') : undefined;
      if (!/^[a-f0-9]{32}$/.test(id) || (send && !/^[a-f0-9]{16}$/.test(send))) throw new Error('微信远程账号标识无效');
      const current = { id, send };
      if (!stored || stored.send !== send) this.setMeta(name, current);
      return current;
    }).immediate();
  }

  pinIdentity(username: string, baseline: string[], now: number) {
    const current = this.keyed('identity', username);
    return this.db.transaction(() => {
      const pinned = this.getMeta<string>('identity');
      if (pinned) return pinned === current;
      this.setMeta('identity', current);
      for (const chatId of baseline) this.putRule({ chatId, listen: false, retain: false, send: true,
        sendId: newToken(18), updatedAt: now, failures: 0, nextCheck: now });
      return true;
    }).immediate();
  }

  rule(chatId: string) {
    const key = this.keyed('chat', chatId);
    const row = this.db.prepare('SELECT data FROM rules WHERE chat_key = ?').get(key) as { data: Buffer } | undefined;
    return row && this.open<Rule>('rules', key, row.data);
  }

  rules() {
    return (this.db.prepare('SELECT chat_key, data FROM rules ORDER BY chat_key').all() as RuleRow[])
      .map((row) => this.open<Rule>('rules', row.chat_key, row.data));
  }

  sendBlocked(chatId: string) {
    return Boolean(this.db.prepare('SELECT 1 FROM blocked_recipients WHERE chat_key = ?').get(this.keyed('chat', chatId)));
  }

  chatReviewAllowed(chatId: string, review: NonNullable<SendDraft['chatReview']>) {
    const rule = this.rule(chatId);
    return review.sendId === null ? !rule && !this.sendBlocked(chatId) : rule?.send === true && rule.sendId === review.sendId;
  }

  putRule(rule: Rule) {
    const key = this.keyed('chat', rule.chatId);
    this.db.prepare('INSERT OR REPLACE INTO rules VALUES (?, ?, ?)')
      .run(key, Number(rule.retain), this.seal('rules', key, rule));
  }

  private clearMessageConsent(chatKey: string) {
    this.db.prepare('DELETE FROM retained_messages WHERE id IN (SELECT id FROM messages WHERE chat_key = ?)').run(chatKey);
  }

  private clearRecalls(chatKey: string) {
    this.db.prepare('DELETE FROM recalled_messages WHERE id IN (SELECT id FROM messages WHERE chat_key = ?)').run(chatKey);
  }

  private initializePermissions() {
    const initialized = this.getMeta<boolean>('explicitMessageConsent') === true;
    for (const rule of this.rules()) {
      const chatKey = this.keyed('chat', rule.chatId);
      const updated = { ...rule };
      if (rule.retain && rule.retainSince === undefined) {
        this.clearMessageConsent(chatKey);
        // Legacy rules record only the most recent explicit policy save.
        if (!initialized) this.db.prepare('INSERT INTO retained_messages SELECT id FROM messages WHERE chat_key = ? AND received > ?')
          .run(chatKey, rule.updatedAt);
        updated.retainSince = rule.updatedAt;
      }
      if (!rule.listen || !rule.listenId) this.clearMessageReads(chatKey);
      if (rule.listen && !rule.listenId) {
        updated.listenSince = rule.updatedAt;
        updated.listenId = newToken(18);
      }
      if (rule.retain && !rule.retainId) updated.retainId = newToken(18);
      if (rule.send && !rule.sendId) updated.sendId = newToken(18);
      if (updated.retainSince !== rule.retainSince || updated.listenId !== rule.listenId || updated.retainId !== rule.retainId
        || updated.sendId !== rule.sendId) {
        this.putRule(updated);
      }
    }
    this.db.prepare('DELETE FROM pending_message_reads WHERE chat_key NOT IN (SELECT chat_key FROM rules)').run();
    this.db.prepare(`DELETE FROM retained_messages WHERE NOT EXISTS (SELECT 1 FROM messages m
      JOIN rules r ON r.chat_key = m.chat_key AND r.retain = 1 WHERE m.id = retained_messages.id)`).run();
    if (!initialized) this.setMeta('explicitMessageConsent', true);
  }

  setPermissions(chatId: string, flags: Pick<Rule, 'listen' | 'retain' | 'send'>, now: number, direct = false) {
    const at = this.retentionTime(now);
    this.db.transaction(() => {
      const key = this.keyed('chat', chatId);
      const previous = this.rule(chatId);
      if (!flags.retain || !previous?.retain) this.clearMessageConsent(key);
      if (!flags.listen || !previous?.listen) {
        this.clearMessageReads(key);
        this.clearRecalls(key);
      }
      if (!flags.listen && previous?.listen) {
        for (const item of this.webhookSubscriptions()) if (item.chatId === chatId) this.removeWebhookSubscription(item.id);
      }
      if (!flags.send) {
        this.db.prepare('INSERT OR IGNORE INTO blocked_recipients VALUES (?)').run(key);
        this.revokePendingSends(now, target => target === chatId);
      } else {
        this.db.prepare('DELETE FROM blocked_recipients WHERE chat_key = ?').run(key);
        if (!previous?.send) this.revokePendingSends(now, (target, draft) => target === chatId && Boolean(draft.chatReview));
      }
      if (!flags.listen && !flags.retain && !flags.send) {
        this.db.prepare('DELETE FROM rules WHERE chat_key = ?').run(key);
      } else {
        this.putRule({ chatId, ...flags, updatedAt: at, failures: 0, nextCheck: now,
          sendId: flags.send ? previous?.sendId ?? newToken(18) : undefined,
          directSend: flags.send && direct ? previous?.directSend ?? { id: newToken(18), since: at } : undefined,
          listenSince: flags.listen ? previous?.listenSince ?? at : undefined,
          listenId: flags.listen ? previous?.listenId ?? newToken(18) : undefined,
          retainSince: flags.retain ? previous?.retainSince ?? at : undefined,
          retainId: flags.retain ? previous?.retainId ?? newToken(18) : undefined });
      }
      this.pruneRows(now);
    }).immediate();
  }

  revokeDirectSend(chatId: string, now: number) {
    const rule = this.rule(chatId);
    if (!rule?.send || !rule.directSend) return false;
    this.putRule({ ...rule, updatedAt: this.retentionTime(now), directSend: undefined });
    return true;
  }

  addEvent(source: string, event: LocalEvent, now: number, listenId?: string) {
    if (event.time > now || !this.withinRetention(event.time, now)) return;
    const id = this.keyed('event', source);
    this.db.prepare('INSERT OR IGNORE INTO events(item_key, received, data) VALUES (?, ?, ?)')
      .run(id, event.time, this.seal('events', id, { ...event, listenId }));
  }

  events(after: number, limit: number, now: number, since = now - messageLifetime, through = Number.MAX_SAFE_INTEGER) {
    const rows = this.db.prepare('SELECT seq, item_key, received, data FROM events WHERE seq > ? AND seq <= ? AND received > ? ORDER BY seq LIMIT ?')
      .all(after, through, Math.max(since, this.eventAndQueueCutoff(now)), limit) as EventRow[];
    return { items: this.visibleEvents(rows), nextCursor: rows.at(-1)?.seq ?? after };
  }

  incomingKind(event: LocalEvent, now: number) {
    if (event.kind !== 'message' || !event.messageId) return;
    // Older encrypted events contain only the associated message ID.
    const kind = event.messageKind ?? messageKind(this.savedMessage(event.messageId, now)?.message ?? {});
    if (kind !== 'system' && kind !== 'nudge' && kind !== 'file_upload_notice' && kind !== 'recalled') return kind;
  }

  inboundEvents(after: number, limit: number, now: number, filter: { chatId?: string; kinds?: MessageKind[]; through?: number }) {
    const latest = this.latestEventCursor();
    const through = Math.max(after, Math.min(filter.through ?? latest, latest));
    const page = this.events(after, limit, now, undefined, through);
    const items = page.items.flatMap(event => {
      if (filter.chatId && event.chatId !== filter.chatId) return [];
      const kind = this.incomingKind(event, now);
      return kind && (!filter.kinds || filter.kinds.includes(kind)) ? [{ ...event, messageKind: kind }] : [];
    });
    const hasMore = page.nextCursor > after && page.nextCursor < through;
    const gaps = page.items.filter(event => event.kind === 'event_gap' && (!filter.chatId || !event.chatId || event.chatId === filter.chatId));
    return { items, through, hasMore, nextCursor: hasMore ? page.nextCursor : through,
      ...(gaps.length ? { gaps: gaps.map(({ cursor, state }) => ({ cursor, state })) } : {}) };
  }

  recentEvents(limit: number, now: number) {
    const rows = this.db.prepare('SELECT seq, item_key, received, data FROM events WHERE received > ? ORDER BY seq DESC LIMIT ?')
      .all(this.eventAndQueueCutoff(now), limit) as EventRow[];
    return this.visibleEvents(rows);
  }

  latestEventCursor() {
    const row = this.db.prepare('SELECT max(seq) AS cursor FROM events').get() as { cursor: number | null };
    return row.cursor ?? 0;
  }

  webhookSubscriptionId(grantId: string, name: WxWebhookEvent, chatId: string | undefined, callback: string, options?: WxWebhookSubscription['options']) {
    return 'sub_' + this.keyed('webhook', JSON.stringify([grantId, name, chatId, callback, ...(options ? [options] : [])]));
  }

  webhookSubscriptions() {
    const rows = this.db.prepare('SELECT id, data FROM event_subscriptions ORDER BY id').all() as { id: string; data: Buffer }[];
    return rows.map(row => this.open<WxWebhookSubscription>('event_subscriptions', row.id, row.data));
  }

  webhookSubscription(id: string) {
    const row = this.db.prepare('SELECT data FROM event_subscriptions WHERE id = ?').get(id) as { data: Buffer } | undefined;
    return row && this.open<WxWebhookSubscription>('event_subscriptions', id, row.data);
  }

  putWebhookSubscription(subscription: WxWebhookSubscription) {
    this.db.prepare('INSERT OR REPLACE INTO event_subscriptions VALUES (?, ?, ?)')
      .run(subscription.id, subscription.expires, this.seal('event_subscriptions', subscription.id, subscription));
  }

  removeWebhookSubscription(id: string) {
    this.db.prepare('DELETE FROM event_subscriptions WHERE id = ?').run(id);
  }

  private visibleEvents(rows: EventRow[]) {
    return rows.flatMap((row) => {
      const { listenId, ...event } = this.open<LocalEvent & { listenId?: string }>('events', row.item_key, row.data);
      const policy = event.chatId ? this.rule(event.chatId) : undefined;
      if (event.chatId && (!policy?.listen || (listenId ? listenId !== policy.listenId
        : event.time < (policy.listenSince ?? policy.updatedAt)))) return [];
      return [{ cursor: row.seq, ...event }];
    });
  }

  saveMessage(message: LocalMessage, received: number, now: number, allowRetention = true) {
    if (!Number.isSafeInteger(received) || received > now || !this.withinRetention(received, now)) return false;
    return this.db.transaction(() => {
      const policy = this.rule(message.chatId);
      if (!policy?.listen || policy.error) return false;
      const id = this.keyed('message', message.id);
      const inserted = this.db.prepare('INSERT OR IGNORE INTO messages VALUES (?, ?, ?, ?)')
        .run(id, this.keyed('chat', message.chatId), received, this.seal('messages', id, message));
      if (inserted.changes && allowRetention && policy.retain && policy.retainSince !== undefined && received >= policy.retainSince) {
        this.db.prepare('INSERT INTO retained_messages VALUES (?)').run(id);
      }
      return inserted.changes === 1;
    }).immediate();
  }

  private clearMessageReads(chatKey: string) {
    this.db.prepare('DELETE FROM pending_message_reads WHERE chat_key = ?').run(chatKey);
  }

  pendingMessageReadCount(now: number) {
    return (this.db.prepare('SELECT count(*) AS total FROM pending_message_reads WHERE occurred > ?')
      .get(this.eventAndQueueCutoff(now)) as { total: number }).total;
  }

  queueMessageReads(after: string | null, next: string, reads: MessageRead[], now: number, cursorExpired: boolean,
    recalls: ObservedRecall[] = []) {
    this.db.transaction(() => {
      if ((this.getMeta<string | null>('eventCursor') ?? null) !== after) return;
      const current = reads.filter(read => this.withinRetention(read.occurred, now));
      if (this.pendingMessageReadCount(now) + current.length > pendingMessageReadLimit) return;
      const insert = this.db.prepare('INSERT OR IGNORE INTO pending_message_reads VALUES (?, ?, ?, ?, 0, ?)');
      for (const read of current) {
        const id = this.keyed('message-read', JSON.stringify([read.chatId, read.messageId, read.listenId]));
        insert.run(id, this.keyed('chat', read.chatId), read.occurred, now, this.seal('message-read', id, read));
      }
      for (const recall of recalls) this.observeRecall(recall, now);
      if (cursorExpired) this.addEvent('gap:' + after, { kind: 'event_gap', state: 'native_cursor_expired', time: now }, now);
      if (next !== after) this.setMeta('eventCursor', next);
    }).immediate();
  }

  private observeRecall(recall: ObservedRecall, now: number) {
    const policy = this.rule(recall.chatId);
    if (!policy?.listen || policy.error || policy.listenId !== recall.listenId || recall.occurred > now
      || recall.occurred < (policy.listenSince ?? policy.updatedAt) || !this.withinRetention(recall.occurred, now)) return;
    const original = recall.messageId ? this.savedMessage(recall.messageId, now) : undefined;
    let available = false;
    if (recall.messageId) {
      const pendingId = this.keyed('message-read', JSON.stringify([recall.chatId, recall.messageId, recall.listenId]));
      this.db.prepare('DELETE FROM pending_message_reads WHERE id = ?').run(pendingId);
      if (original?.message.chatId === recall.chatId && original.message.direction !== 'outgoing'
        && (original.message.serverId === undefined || original.message.serverId === recall.serverId)
        && original.received >= (policy.listenSince ?? policy.updatedAt) && original.received <= recall.occurred) {
        const id = this.keyed('message', recall.messageId);
        this.db.prepare('INSERT OR IGNORE INTO recalled_messages VALUES (?, ?, ?)').run(id, recall.occurred,
          this.seal('recalls', id, { listenId: recall.listenId, time: recall.occurred }));
        available = true;
      }
    }
    const eventKey = 'recall:' + JSON.stringify([recall.listenId, recall.chatId, recall.serverId]);
    this.addEvent(eventKey, { kind: 'message_recalled', time: recall.occurred, chatId: recall.chatId,
      state: available ? 'recall_copy_available' : 'recall_original_unavailable' }, now, recall.listenId);
  }

  dueMessageReads(now: number, limit: number): PendingMessageRead[] {
    const results = this.db.prepare(`SELECT id, failures, data FROM pending_message_reads
      WHERE occurred > ? AND due <= ? ORDER BY due, occurred, id LIMIT ?`).all(this.eventAndQueueCutoff(now), now, limit) as MessageReadRow[];
    return results.map(({ id, failures, data }) => ({ ...this.open<MessageRead>('message-read', id, data), id, failures }));
  }

  messageReadPolicy(read: PendingMessageRead, now: number) {
    const policy = this.rule(read.chatId);
    return policy?.listen && !policy.error && policy.listenId === read.listenId
      && this.withinRetention(read.occurred, now) ? policy : undefined;
  }

  private removeMessageRead(read: PendingMessageRead) {
    return this.db.prepare('DELETE FROM pending_message_reads WHERE id = ? AND failures = ?').run(read.id, read.failures).changes === 1;
  }

  finishMessageRead(read: PendingMessageRead, now: number, message?: LocalMessage, error?: 'message_read_unavailable' | 'message_read_invalid') {
    this.db.transaction(() => {
      if (!this.removeMessageRead(read)) return;
      const policy = this.messageReadPolicy(read, now);
      if (!policy) return;
      if (error) {
        const window = Math.floor(now / readFailureInterval);
        this.addEvent('read-gap:' + read.listenId + ':' + window,
          { kind: 'event_gap', state: error, chatId: read.chatId, time: now }, now, read.listenId);
      }
      if (message) {
        // Replaying a read cannot extend the original retention period or apply a newer permission.
        const received = Math.min(read.occurred, Date.parse(message.createdAt));
        if (this.saveMessage(message, received, now, read.retainId !== undefined && read.retainId === policy.retainId)) {
          this.addEvent('message:' + message.id, { kind: 'message', time: received, chatId: read.chatId,
            messageId: message.id, messageKind: messageKind(message) }, now, read.listenId);
        }
      }
    }).immediate();
  }

  retryMessageRead(read: PendingMessageRead, now: number) {
    if (!this.messageReadPolicy(read, now)) return this.finishMessageRead(read, now);
    const delay = messageRetryDelays[read.failures];
    if (delay === undefined) return this.finishMessageRead(read, now, undefined, 'message_read_unavailable');
    this.db.prepare('UPDATE pending_message_reads SET due = ?, failures = failures + 1 WHERE id = ? AND failures = ?')
      .run(now + delay, read.id, read.failures);
  }

  savedMessage(id: string, now: number) {
    const key = this.keyed('message', id);
    const row = this.db.prepare(`SELECT m.id, m.received, m.data, ${hasRetentionConsent} AS retained FROM messages m
      WHERE m.id = ?`).get(key) as (MessageRow & { retained: number }) | undefined;
    if (!row || (row.retained !== 1 && !this.withinRetention(row.received, now))) return;
    return { received: row.received, retained: row.retained === 1, message: this.open<LocalMessage>('messages', row.id, row.data) };
  }

  retainedPage({ limit, cursor, chatId, senderId, keyword, from, to, type, day, kinds }: ArchiveQuery, now: number,
    source: ArchiveSource = 'retained') {
    const at = this.retentionTime(now);
    const recalls = source === 'recalled';
    const term = keyword?.normalize('NFKC').toLowerCase();
    const filter = JSON.stringify([chatId, senderId, term, from, to, type, ...(day ? [day.date, day.timeZone] : []),
      ...(kinds ? [kinds] : []), ...(recalls ? [source] : [])]);
    let boundary = { id: '~', received: at };
    if (cursor !== undefined) {
      if (!/^[A-Za-z0-9_-]{40,240}$/.test(cursor)) return;
      try {
        const bytes = Buffer.from(cursor, 'base64url');
        if (bytes.toString('base64url') !== cursor) return;
        boundary = this.open<typeof boundary>('archive-page', filter, bytes);
        if (!/^[a-f0-9]{64}$/.test(boundary.id) || !Number.isSafeInteger(boundary.received) || boundary.received > at) return;
      } catch { return; }
    }

    const maxItems = Math.min(limit, archivePageLimit);
    const since = from === undefined ? -Infinity : Date.parse(from);
    const until = to === undefined ? Infinity : Date.parse(to);
    const position = recalls ? 'r.observed' : 'm.received';
    const joinRecall = recalls ? 'JOIN recalled_messages r ON r.id = m.id' : '';
    const eligible = recalls ? `(m.received > @cutoff OR ${hasRetentionConsent})` : hasRetentionConsent;
    const rows = this.db.prepare(`SELECT m.id, m.received, m.data, ${position} AS position${recalls ? ', r.data AS recall' : ''}
      FROM messages m ${joinRecall}
      WHERE (${position}, m.id) < (@received, @id) AND ${eligible} ${chatId === undefined ? '' : 'AND m.chat_key = @chat'}
      ORDER BY ${position} DESC, m.id DESC LIMIT @scanLimit`).iterate({ ...boundary, cutoff: at - messageLifetime,
        chat: chatId === undefined ? null : this.keyed('chat', chatId), scanLimit: archiveScanLimit + 1 }) as Iterable<ArchiveRow>;

    const items: (Omit<LocalMessage, 'chatId' | 'serverId'> & { threadId: string; receivedAt: string; recalledAt?: string })[] = [];
    let last: ArchiveRow | undefined;
    let scanned = 0;
    let missingSubtype = 0;
    const filtersAppMessages = kinds?.some(kind => appMessageKinds.has(kind));
    const result = (nextCursor: string | null) => ({ items, nextCursor,
      ...(missingSubtype ? { coverage: { partial: true, missingSubtype } } : {}) });
    for (const row of rows) {
      if (last && (scanned >= archiveScanLimit || items.length >= maxItems)) {
        const nextCursor = this.seal('archive-page', filter, { id: last.id, received: last.position }).toString('base64url');
        return result(nextCursor);
      }
      scanned++;
      last = row;
      const { chatId: threadId, serverId: _serverId, ...message } = this.open<LocalMessage>('messages', row.id, row.data);
      const recall = row.recall && this.open<{ listenId: string; time: number }>('recalls', row.id, row.recall);
      if (recall) {
        const policy = this.rule(threadId);
        if (!policy?.listen || policy.error || policy.listenId !== recall.listenId) continue;
      }
      const time = recall ? recall.time : Date.parse(message.createdAt);
      if ((senderId !== undefined && message.senderId !== senderId) || (type !== undefined && message.type !== type)
        || !(time >= since && time < until) || (day && !day.includes(time))
        || (term && !message.body?.normalize('NFKC').toLowerCase().includes(term))) continue;
      if (kinds && !(recall && kinds.includes('recalled')) && !matchesMessageKinds(message, kinds)) {
        if (filtersAppMessages && message.type === 49 && message.appMessageType === undefined) missingSubtype++;
        continue;
      }
      items.push({ ...message, threadId, receivedAt: new Date(row.received).toISOString(),
        ...(recall ? { recalledAt: new Date(recall.time).toISOString() } : {}) });
    }
    return result(null);
  }

  private draftRequest(grantId: string, idempotencyKey: string, payload: SendPayload, upload: boolean) {
    const key = this.keyed('draft-lookup', JSON.stringify([grantId, idempotencyKey]));
    const fingerprint = this.keyed(upload ? 'draft-upload' : 'draft-payload', JSON.stringify(payload));
    return { key, fingerprint };
  }

  private readDraftRequest({ key, fingerprint }: { key: string; fingerprint: string }, at: number) {
    const row = this.db.prepare('SELECT * FROM drafts WHERE lookup_key = ? AND expires > ?')
      .get(key, at) as (DraftRow & { fingerprint: string }) | undefined;
    if (row) return row.fingerprint === fingerprint ? this.decodeDraft(row) : 'conflict' as const;
  }

  findDraftRequest(grantId: string, idempotencyKey: string, payload: SendPayload, now: number, upload: boolean) {
    return this.readDraftRequest(this.draftRequest(grantId, idempotencyKey, payload, upload), this.sendDraftTime(now));
  }

  queueDraft(grantId: string, idempotencyKey: string, payload: SendPayload, now: number, initial: 'pending' | 'upload' | 'direct' = 'pending',
    chatReview?: SendDraft['chatReview']):
    (SendDraft & { replayed?: true }) | 'conflict' | 'queue_full' {
    const request = this.draftRequest(grantId, idempotencyKey, payload, initial === 'upload');
    const { key, fingerprint } = request;
    const at = this.sendDraftTime(now);
    return this.db.transaction(() => {
      const existing = this.readDraftRequest(request, at);
      if (existing) return existing === 'conflict' ? existing : { ...existing, replayed: true as const };
      const id = newToken(18);
      if (initial === 'direct') {
        const draft = { id, grantId, idempotencyKey, payload, direct: true, state: 'running',
          created: at, expires: at + resultLifetime } satisfies SendDraft;
        this.db.prepare('INSERT INTO drafts VALUES (?, ?, ?, ?, ?, ?, ?)')
          .run(id, key, fingerprint, draft.created, draft.expires, draft.state, this.draftReceipt(draft));
        return draft;
      }
      const { count, bytes } = this.db.prepare("SELECT count(*) AS count, coalesce(sum(length(data)), 0) AS bytes FROM drafts WHERE state IN ('upload','pending')")
        .get() as { count: number; bytes: number };
      if (count >= 32) return 'queue_full' as const;
      const draft = { id, grantId, idempotencyKey, nativeKeyScope: 'grant', payload, state: initial, chatReview,
        created: at, expires: at + draftLifetime } satisfies SendDraft;
      const data = this.seal('drafts', id, { grantId, idempotencyKey, nativeKeyScope: draft.nativeKeyScope, payload, chatReview });
      if (bytes + data.length > pendingDraftByteLimit) return 'queue_full' as const;
      this.db.prepare('INSERT INTO drafts VALUES (?, ?, ?, ?, ?, ?, ?)').run(id, key, fingerprint, draft.created, draft.expires, draft.state, data);
      return draft;
    }).immediate();
  }

  queueTextBatch(grantId: string, key: string, chatIds: string[], text: string, now: number) {
    const id = this.keyed('send-batch', JSON.stringify([grantId, key]));
    const fingerprint = this.keyed('send-batch-payload', JSON.stringify([[...chatIds].sort(), text]));
    const at = this.sendDraftTime(now);
    try {
      return this.db.transaction(() => {
        const stored = this.db.prepare('SELECT fingerprint, data FROM send_batches WHERE id = ?')
          .get(id) as { fingerprint: string; data: Buffer } | undefined;
        if (stored) return stored.fingerprint === fingerprint ? this.open<SendBatchEntry[]>('send-batches', id, stored.data) : 'conflict' as const;
        const entries = chatIds.map(chatId => {
          const itemKey = 'batch-' + this.keyed('send-batch-item', JSON.stringify([id, chatId]));
          const draft = this.queueDraft(grantId, itemKey, { chatId, text }, now);
          if (typeof draft === 'string') throw new BatchDraftError(draft);
          return { chatId, approvalId: draft.id };
        });
        this.db.prepare('INSERT INTO send_batches VALUES (?, ?, ?, ?)')
          .run(id, fingerprint, at + resultLifetime, this.seal('send-batches', id, entries));
        return entries;
      }).immediate();
    } catch (error) {
      if (error instanceof BatchDraftError) return error.reason;
      throw error;
    }
  }

  attachToDraft(id: string, attachment: DraftAttachment, now: number, file?: Buffer) {
    const at = this.sendDraftTime(now);
    return this.db.transaction(() => {
      const draft = this.readDraft(id, at);
      if (draft?.state !== 'upload' || !draft.payload) return 'draft_missing';
      const { grantId, idempotencyKey, nativeKeyScope, payload } = draft;
      const data = this.seal('drafts', id, { grantId, idempotencyKey, nativeKeyScope, payload: { ...payload, attachment } });
      const { bytes } = this.db.prepare("SELECT coalesce(sum(length(data)), 0) AS bytes FROM drafts WHERE id <> ? AND expires > ? AND state IN ('upload','pending')")
        .get(id, at) as { bytes: number };
      if (bytes + data.length > pendingDraftByteLimit) return 'approval_queue_full';
      if (attachment.stored) {
        if (!file || file.length !== attachment.stored.byteLength) return 'draft_missing';
        const stored = this.db.prepare('SELECT coalesce(sum(length(data) - ?), 0) AS bytes FROM draft_attachments')
          .get(sealedBytesOverhead) as { bytes: number };
        if (stored.bytes + file.length > pendingAttachmentByteLimit) return 'approval_queue_full';
        this.db.prepare('INSERT INTO draft_attachments VALUES (?, ?)')
          .run(id, this.sealBytes('draft_attachments', id, file));
      }
      this.db.prepare("UPDATE drafts SET state = 'pending', data = ? WHERE id = ?").run(data, id);
      return 'attachment_ready';
    }).immediate();
  }

  private decodeDraft(row: DraftRow): SendDraft {
    const { id, state, created, expires } = row;
    const data = this.open<Pick<SendDraft, 'grantId' | 'idempotencyKey' | 'payload' | 'result' | 'direct' | 'recipientKey' | 'nativeKeyScope' | 'chatReview'>>(
      'drafts', id, row.data);
    return { id, state, created, expires, ...data };
  }

  private draftReceipt(draft: SendDraft, result?: object) {
    const { grantId, idempotencyKey, direct, nativeKeyScope, payload } = draft;
    const recipientKey = payload ? this.keyed('chat', payload.chatId) : draft.recipientKey;
    return this.seal('drafts', draft.id, { grantId, idempotencyKey, direct, nativeKeyScope, recipientKey, result });
  }

  private revokePendingSends(now: number, revoked: (chatId: string, draft: SendDraft) => boolean) {
    const at = this.retentionTime(now);
    const update = this.db.prepare("UPDATE drafts SET state = 'denied', data = ?, expires = ? WHERE id = ?");
    for (const draft of this.pendingDrafts(now)) {
      if (draft.payload && revoked(draft.payload.chatId, draft)) {
        update.run(this.draftReceipt(draft, revokedSend), at + resultLifetime, draft.id);
      }
    }
  }

  private recoverLegacyDrafts(now: number) {
    // Prior versions left the full payload in claimed drafts with a five-minute expiry.
    const rows = this.db.prepare("SELECT * FROM drafts WHERE state = 'running' AND created > ? AND expires - created = ?")
      .all(now - resultLifetime, draftLifetime) as DraftRow[];
    const update = this.db.prepare("UPDATE drafts SET data = ?, expires = ? WHERE id = ? AND state = 'running'");
    for (const row of rows) {
      const draft = this.decodeDraft(row);
      update.run(this.draftReceipt(draft), draft.created + resultLifetime, draft.id);
    }
  }

  private readDraft(id: string, at: number) {
    const row = this.db.prepare('SELECT * FROM drafts WHERE id = ? AND expires > ?').get(id, at) as DraftRow | undefined;
    return row && this.decodeDraft(row);
  }

  draft(id: string, now: number) {
    return this.readDraft(id, this.sendDraftTime(now));
  }

  pendingDrafts(now: number) {
    return (this.db.prepare("SELECT * FROM drafts WHERE state IN ('upload','pending') AND expires > ? ORDER BY created LIMIT 32")
      .all(this.sendDraftTime(now)) as DraftRow[]).map((row) => this.decodeDraft(row));
  }

  recentSendReceipts(now: number) {
    return this.db.prepare("SELECT id, created, state FROM drafts WHERE state IN ('running','done','denied') AND expires > ? ORDER BY expires DESC, id LIMIT 10")
      .all(this.sendDraftTime(now)) as Array<Pick<DraftRow, 'id' | 'created' | 'state'>>;
  }

  draftAttachmentBytes(draft: SendDraft) {
    const stored = draft.payload?.attachment?.stored;
    if (!stored || stored.byteLength <= 0 || stored.byteLength > pendingAttachmentByteLimit) return;
    const row = this.db.prepare('SELECT data FROM draft_attachments WHERE draft_id = ? AND length(data) = ?')
      .get(draft.id, stored.byteLength + sealedBytesOverhead) as { data: Buffer } | undefined;
    if (!row) return;
    try { return openVaultBytes(this.encryption, 'draft_attachments', draft.id, row.data); }
    catch { return; }
  }

  claimDraft(id: string, now: number, denying = false) {
    const at = this.sendDraftTime(now);
    return this.db.transaction(() => {
      const draft = this.readDraft(id, at);
      if (!draft?.payload || (draft.state !== 'pending' && !(denying && draft.state === 'upload'))) return;
      const attachmentBytes = denying ? undefined : this.draftAttachmentBytes(draft);
      const receipt = this.draftReceipt(draft, denying ? { state: 'denied' } : undefined);
      this.db.prepare("UPDATE drafts SET state = ?, data = ?, expires = ? WHERE id = ?")
        .run(denying ? 'denied' : 'running', receipt, at + resultLifetime, id);
      return { ...draft, attachmentBytes };
    }).immediate();
  }

  finishDraft(draft: SendDraft, state: 'done' | 'denied', result: object) {
    this.db.prepare("UPDATE drafts SET state = ?, data = ? WHERE id = ? AND state = 'running'")
      .run(state, this.draftReceipt(draft, result), draft.id);
  }

  recordNativeReceipt(previous: SendDraft, result: object, now: number) {
    const at = this.sendDraftTime(now);
    this.db.transaction(() => {
      const current = this.readDraft(previous.id, at);
      if (!current || (current.state !== 'running' && current.state !== 'done') || current.state !== previous.state
        || current.expires !== previous.expires || JSON.stringify(current.result) !== JSON.stringify(previous.result)) return;
      this.db.prepare("UPDATE drafts SET state = 'done', data = ? WHERE id = ?")
        .run(this.draftReceipt(current, result), current.id);
    }).immediate();
  }

  beginUpload(now: number) {
    return this.db.transaction(() => {
      const { count } = this.db.prepare('SELECT count(*) AS count FROM upload_cleanup').get() as { count: number };
      if (count >= activeUploadLimit) return;
      const id = newToken(18);
      this.db.prepare('INSERT INTO upload_cleanup(id, created, due) VALUES (?, ?, ?)').run(id, now, now + uploadStartGrace);
      return id;
    }).immediate();
  }

  recordUpload(id: string, sourceId: string) {
    const result = this.db.prepare('UPDATE upload_cleanup SET source = ? WHERE id = ? AND source IS NULL')
      .run(this.seal('upload_cleanup', id, sourceId), id);
    if (!result.changes) throw new Error('微信上传清理记录不存在');
  }

  dueUploads(now: number) {
    const rows = this.db.prepare('SELECT id, tries, source FROM upload_cleanup WHERE due <= ? ORDER BY due LIMIT 8')
      .all(now) as UploadRow[];
    return rows.map(({ id, tries, source }) => ({ id, tries, sourceId: source ? this.open<string>('upload_cleanup', id, source) : undefined }));
  }

  deferUpload(id: string, next: number) {
    this.db.prepare('UPDATE upload_cleanup SET due = ?, tries = tries + 1 WHERE id = ?').run(next, id);
  }

  finishUpload(id: string) {
    this.db.prepare('DELETE FROM upload_cleanup WHERE id = ?').run(id);
  }

  unconfirmedUpload(id: string, now: number) {
    this.db.transaction(() => {
      const result = this.db.prepare('DELETE FROM upload_cleanup WHERE id = ? AND source IS NULL').run(id);
      if (!result.changes) return;
      const previous = this.getMeta<UnconfirmedUploads>('unconfirmedUploads');
      this.setMeta('unconfirmedUploads', { count: (previous?.count ?? 0) + 1, lastAt: now });
    }).immediate();
  }

  uploadRetention(now: number) {
    const { pending, overdue } = this.db.prepare('SELECT count(*) AS pending, count(CASE WHEN created <= ? THEN 1 END) AS overdue FROM upload_cleanup')
      .get(this.retentionTime(now) - messageLifetime) as { pending: number; overdue: number };
    const unconfirmed = this.getMeta<UnconfirmedUploads>('unconfirmedUploads');
    return { pending, overdue, unconfirmed: unconfirmed?.count ?? 0,
      lastUnconfirmedAt: unconfirmed ? new Date(unconfirmed.lastAt).toISOString() : null };
  }

  private retentionTime(now: number) {
    const tick = this.elapsed();
    this.retentionAt = Math.max(now, this.retentionAt + tick - this.retentionTick);
    this.retentionTick = tick;
    return this.retentionAt;
  }

  withinRetention(received: number, now: number) {
    const cutoff = this.retentionTime(now) - messageLifetime;
    if (received > cutoff) return true;
    // Persist a newly observed expiry before allowing a clock correction or a restart.
    const cleaned = this.getMeta<number>('lastCleanup');
    if (cleaned === undefined || received > cleaned - messageLifetime) this.prune(now);
    return false;
  }

  private eventAndQueueCutoff(now: number) {
    const cutoff = this.retentionTime(now) - messageLifetime;
    const expired = this.db.prepare(`SELECT 1 FROM events WHERE received <= ?
      UNION ALL SELECT 1 FROM pending_message_reads WHERE occurred <= ? LIMIT 1`).get(cutoff, cutoff);
    if (expired) this.prune(now);
    return cutoff;
  }

  private sendDraftTime(now: number) {
    const at = this.retentionTime(now);
    const expired = this.db.prepare(`SELECT 1 FROM drafts WHERE expires <= ?
      UNION ALL SELECT 1 FROM send_batches WHERE expires <= ? LIMIT 1`).get(at, at);
    // Persist the cutoff and cascade staged attachments before returning a lookup result.
    if (expired) this.prune(now);
    return at;
  }

  private pruneRows(now: number) {
    const at = this.retentionTime(now);
    const cutoff = at - messageLifetime;
    this.db.prepare('DELETE FROM events WHERE received <= ?').run(cutoff);
    this.db.prepare('DELETE FROM event_subscriptions WHERE expires <= ?').run(at);
    this.db.prepare('DELETE FROM pending_message_reads WHERE occurred <= ?').run(cutoff);
    this.db.prepare(`DELETE FROM messages AS m WHERE received <= ? AND NOT ${hasRetentionConsent}`).run(cutoff);
    this.db.prepare('DELETE FROM drafts WHERE expires <= ?').run(at);
    this.db.prepare('DELETE FROM send_batches WHERE expires <= ?').run(at);
    const notices = this.getMeta<NotificationProgress>(notificationStateKey);
    if (notices?.receipt && notices.receipt.expiresAt <= at) {
      this.setMeta(notificationStateKey, { ...notices, receipt: undefined,
        last: { state: 'receipt_unavailable', time: at } } satisfies NotificationProgress);
    }
    this.setMeta('lastCleanup', at);
  }

  prune(now: number) {
    this.db.transaction(() => this.pruneRows(now)).immediate();
  }

  counts() {
    return this.db.prepare(`SELECT (SELECT count(*) FROM messages) AS messages,
      (SELECT count(*) FROM messages m WHERE ${hasRetentionConsent}) AS retainedMessages,
      (SELECT count(*) FROM events) AS events,
      (SELECT count(*) FROM drafts WHERE state IN ('upload','pending')) AS pendingDrafts`).get() as
      { messages: number; retainedMessages: number; events: number; pendingDrafts: number };
  }
}
