import { chatIdSchema } from './config.js';
import type { WxConfig, WxManagementConfig } from './config.js';
import { record, WxApi, WxApiError } from './wechat-api.js';
import { notificationStatus } from './wechat-notifications.js';
import { WxUploads } from './wechat-uploads.js';
import { WxVault } from './wechat-vault.js';
import type { LocalMessage, MessageRead, ObservedRecall, PendingMessageRead, Rule } from './wechat-vault.js';

type Connection = 'checking' | 'online' | 'network_error' | 'daemon_unavailable' | 'native_access_denied'
  | 'login_required' | 'reconnecting' | 'account_changed';
const nativeId = /^[A-Za-z0-9][A-Za-z0-9_.:-]{0,4095}$/;
const nativeCursor = /^\d{1,19}$/;
const ruleIntervals = [60_000, 5 * 60_000, 15 * 60_000];
const cleanupInterval = 15_000;
const eventPageLimit = 16;
const eventRecoveryLimit = 200;
const simultaneousMessageReads = 8;
export const chatCatalogs = { recent: '/threads', contacts: '/contacts', groups: '/groups' } as const;
export type ChatCatalog = keyof typeof chatCatalogs;
const chatCatalogLimit = 12;

function catalogChat(raw: unknown, accountId: string, source: ChatCatalog) {
  const item = record(raw);
  const parsed = chatIdSchema.safeParse(item.id);
  if (!parsed.success || (item.accountId !== undefined && item.accountId !== accountId)) return;
  const id = parsed.data;
  const identity = source === 'contacts' ? item.username : source === 'groups' ? item.roomId : item.peerId;
  if ((identity !== undefined && identity !== id) || (source === 'groups' && !id.endsWith('@chatroom'))
    || (source === 'contacts' && id.endsWith('@chatroom'))) return;
  const label = typeof item.displayName === 'string'
    ? item.displayName.replace(/[\p{Bidi_Control}\p{Cc}]/gu, '').trim().slice(0, 160) : '';
  const kind = id.endsWith('@chatroom') ? '群聊' : item.kind === 'system' ? '系统会话' : '联系人';
  return { id, label: label || id, kind };
}
export type PolicyChat = NonNullable<ReturnType<typeof catalogChat>>;

export function validNativeId(value: unknown): value is string {
  return typeof value === 'string' && nativeId.test(value);
}

export function validServerMessageId(value: unknown): value is string {
  return typeof value === 'string' && /^[1-9][0-9]{0,19}$/.test(value);
}

export const storedMessageBodyLimit = 16_384;

export function localMessage(raw: unknown): LocalMessage | undefined {
  const item = record(raw);
  if (!validNativeId(item.id) || !chatIdSchema.safeParse(item.threadId).success
    || typeof item.threadId !== 'string' || typeof item.createdAt !== 'string'
    || !Number.isFinite(Date.parse(item.createdAt))) return;
  return {
    id: item.id, chatId: item.threadId, createdAt: item.createdAt,
    ...(validServerMessageId(item.serverId) ? { serverId: item.serverId } : {}),
    ...(typeof item.senderId === 'string' && chatIdSchema.safeParse(item.senderId).success ? { senderId: item.senderId } : {}),
    ...(typeof item.direction === 'string' ? { direction: item.direction.slice(0, 24) } : {}),
    ...(typeof item.type === 'number' && Number.isSafeInteger(item.type) ? { type: item.type } : {}),
    ...(item.type === 49 && typeof item.appMessageType === 'number' && Number.isSafeInteger(item.appMessageType)
      ? { appMessageType: item.appMessageType } : {}),
    ...(typeof item.body === 'string' ? { body: item.body.slice(0, storedMessageBodyLimit) } : {}),
  };
}

export class WxAccount {
  readonly api: WxApi;
  readonly vault: WxVault;
  readonly uploads: WxUploads;
  private state: Connection = 'checking';
  private authenticated = false;
  private verified = false;
  private incomingTransport?: string;
  private lastSuccess?: number;
  private checkPromise?: Promise<boolean>;
  private pollPromise?: Promise<void>;
  private cycle?: ReturnType<typeof setTimeout>;
  private cleanup?: ReturnType<typeof setInterval>;
  private ended = false;
  private consecutiveFailures = 0;
  private nextPoll?: number;
  private readonly stop = new AbortController();

  constructor(
    readonly id: string, readonly label: string, endpoint: string, tokenFile: string,
    private readonly baseline: string[], private readonly management: WxManagementConfig, private readonly now: () => number,
  ) {
    this.api = new WxApi(endpoint, id, tokenFile);
    this.vault = new WxVault(management.dataDir, management.keyFile, id, now(),
      now === Date.now ? () => Math.floor(performance.now()) : undefined);
    this.uploads = new WxUploads(this.api, this.vault, now, this.stop.signal);
    this.lastSuccess = this.vault.getMeta<number>('lastSuccess');
  }

  start() {
    if (this.cycle || this.ended) return;
    this.schedule(1);
    void this.uploads.sweep();
    this.cleanup = setInterval(() => {
      try { this.vault.prune(this.now()); } catch { console.error('微信网关过期数据清理失败'); }
      void this.uploads.sweep();
    }, cleanupInterval);
    this.cleanup.unref();
  }

  close() {
    this.ended = true;
    this.stop.abort();
    clearTimeout(this.cycle);
    clearInterval(this.cleanup);
    this.vault.close();
  }

  get identityVerified() { return this.verified; }
  get online() { return this.state === 'online'; }

  status() {
    const rules = this.vault.rules();
    return {
      accountId: this.id, label: this.label, state: this.state, authenticated: this.authenticated,
      identityVerified: this.verified, incomingTransport: this.incomingTransport,
      lastSuccessAt: this.lastSuccess ? new Date(this.lastSuccess).toISOString() : null,
      nextCheckAt: this.nextPoll ? new Date(this.nextPoll).toISOString() : null,
      listenRules: rules.filter(({ listen }) => listen).length,
      invalidRules: rules.filter(({ error }) => error).length,
      pendingMessageReads: this.vault.pendingMessageReadCount(this.now()),
      notifications: notificationStatus(this.vault, this.management.notifications?.accountIds.includes(this.id) ?? false),
      nativeRetention: 'native_profile_retention_unmanaged',
    };
  }

  retention() {
    const lastCleanup = this.vault.getMeta<number>('lastCleanup');
    return {
      shortTermDays: 7, lastCleanupAt: lastCleanup === undefined ? null : new Date(lastCleanup).toISOString(),
      archivePolicy: 'new_messages_after_consent',
      ...this.vault.counts(), stagingUploads: this.vault.uploadRetention(this.now()), nativeRetention: 'native_profile_retention_unmanaged',
    };
  }

  async nativeAutoDownloadLimit(signal?: AbortSignal) {
    try {
      const stopped = signal ? AbortSignal.any([signal, this.stop.signal]) : this.stop.signal;
      // Native settings are local. A logged-out account can still match the pinned identity.
      if (stopped.aborted || !await this.check() || stopped.aborted) return null;
      const limit = await this.api.autoDownloadLimit(stopped);
      if (limit !== null && !stopped.aborted && await this.check(true) && !stopped.aborted) return limit;
    } catch { /* The native settings endpoint is optional for reporting local retention. */ }
    return null;
  }

  async nativeLoginProgress(signal?: AbortSignal) {
    const accountNeedsLogin = () => this.verified && !this.authenticated
      && (this.state === 'login_required' || this.state === 'reconnecting');
    if (!accountNeedsLogin()) return;
    const stopped = signal ? AbortSignal.any([signal, this.stop.signal]) : this.stop.signal;
    if (stopped.aborted) return;
    try {
      const progress = await this.api.loginProgress(this.now, stopped);
      if (!stopped.aborted && accountNeedsLogin()) return progress;
    } catch { /* A missing native event receipt does not invalidate the connection status. */ }
  }

  private async policyRead(path: string, signal: AbortSignal, query?: { limit: number; search?: string; cursor?: string }) {
    const budget = AbortSignal.any([signal, this.stop.signal, AbortSignal.timeout(5000)]);
    if (budget.aborted || !await this.check() || this.state !== 'online') throw new WxApiError(503);
    const result = await this.api.json(path, { signal: budget, query });
    if (budget.aborted || !await this.check(true) || this.state !== 'online' || budget.aborted) throw new WxApiError(503);
    return result;
  }

  async policyChatPage(source: ChatCatalog, search: string, cursor: string | undefined, signal: AbortSignal) {
    const page = record(await this.policyRead(chatCatalogs[source], signal, { limit: chatCatalogLimit, search: search || undefined, cursor }));
    if (!Array.isArray(page.items) || page.items.length > chatCatalogLimit) throw new WxApiError(502);
    const items = new Map<string, PolicyChat>();
    for (const item of page.items) {
      const chat = catalogChat(item, this.id, source);
      if (chat && !items.has(chat.id)) items.set(chat.id, chat);
    }
    const nextCursor = typeof page.nextCursor === 'string' && page.nextCursor !== cursor
      && Buffer.byteLength(page.nextCursor) <= 8192 ? page.nextCursor : undefined;
    return { items: [...items.values()], nextCursor };
  }

  async policyChat(source: ChatCatalog, id: string, signal: AbortSignal) {
    const chat = catalogChat(await this.policyRead(chatCatalogs[source] + '/' + encodeURIComponent(id), signal), this.id, source);
    if (chat?.id !== id) throw new WxApiError(404);
    return chat;
  }

  private transition(next: Connection, now: number) {
    this.state = next;
    const previous = this.vault.getMeta<{ state: Connection; since: number }>('connection');
    if (previous?.state !== next) {
      this.vault.setMeta('connection', { state: next, since: now });
      this.vault.addEvent('state:' + next + ':' + now, { kind: 'connection', state: next, time: now }, now);
    }
  }

  async check(fresh = false) {
    if (fresh && this.checkPromise) await this.checkPromise;
    this.checkPromise ??= this.probe().finally(() => { this.checkPromise = undefined; });
    return this.checkPromise;
  }

  private async probe() {
    const now = this.now();
    try {
      const value = record(await this.api.json('', { signal: this.stop.signal }));
      if (this.ended) return false;
      if (value.id !== this.id || typeof value.authenticated !== 'boolean') {
        this.verified = false;
        this.authenticated = false;
        this.transition('native_access_denied', now);
        return false;
      }
      this.authenticated = value.authenticated;
      this.incomingTransport = typeof value.incomingTransport === 'string' && /^[a-z_]{1,40}$/.test(value.incomingTransport)
        ? value.incomingTransport : undefined;
      const identity = typeof value.ownUsername === 'string' && value.ownUsername.length <= 256 ? value.ownUsername : '';
      const pinned = this.vault.getMeta<string>('identity');
      this.verified = Boolean(identity && (pinned ? this.vault.keyed('identity', identity) === pinned
        : this.authenticated && value.connection === 'online' && this.vault.pinIdentity(identity, this.baseline, now)));
      if (pinned && identity && !this.verified) this.transition('account_changed', now);
      else if (value.connection === 'reconnecting') this.transition('reconnecting', now);
      else if (!this.authenticated) this.transition('login_required', now);
      else if (value.connection !== 'online') this.transition('reconnecting', now);
      else if (!this.verified) this.transition('native_access_denied', now);
      else {
        if (this.lastSuccess === undefined || this.state !== 'online' || now - this.lastSuccess >= 60_000) {
          this.lastSuccess = now;
          this.vault.setMeta('lastSuccess', now);
        }
        this.transition('online', now);
      }
      return this.verified;
    } catch (error) {
      if (this.ended) return false;
      this.verified = false;
      this.authenticated = false;
      const name = (error as Error).name;
      if (error instanceof WxApiError && [401, 403, 404].includes(error.status)) this.transition('native_access_denied', now);
      else this.transition(name === 'TimeoutError' || error instanceof WxApiError ? 'network_error' : 'daemon_unavailable', now);
      return false;
    }
  }

  private schedule(delay: number) {
    this.nextPoll = this.now() + delay;
    this.cycle = setTimeout(() => {
      void this.pollOnce().catch(() => { /* The next poll retries without logging message data. */ }).finally(() => {
        if (this.ended) return;
        const normal = this.state === 'online' || this.state === 'login_required' || this.state === 'account_changed';
        this.consecutiveFailures = normal ? 0 : Math.min(5, this.consecutiveFailures + 1);
        this.schedule(Math.min(5 * 60_000, this.management.pollMs * 2 ** this.consecutiveFailures));
      });
    }, delay);
    this.cycle.unref();
  }

  pollOnce() {
    return this.pollPromise ??= this.pollAccount().finally(() => { this.pollPromise = undefined; });
  }

  private async pollAccount() {
    if (this.ended) return;
    if (!(await this.check()) || this.ended || this.state !== 'online') return;
    const now = this.now();
    const rules = this.vault.rules().filter(({ listen }) => listen);
    if (!rules.length) {
      if (this.vault.getMeta<string | null>('eventCursor')) this.vault.setMeta('eventCursor', null);
      return;
    }
    await Promise.allSettled(rules.filter(({ nextCheck }) => nextCheck <= now).sort((a, b) => a.nextCheck - b.nextCheck).slice(0, 5)
      .map(rule => this.checkRule(rule.chatId, now)));
    if (this.ended) return;
    await this.receiveEvents();
    if (this.ended || this.state !== 'online') return;
    const pending = this.vault.dueMessageReads(this.now(), simultaneousMessageReads);
    await Promise.allSettled(pending.map(read => this.readMessage(read)));
  }

  private async checkRule(chatId: string, now: number) {
    const rule = this.vault.rule(chatId);
    if (!rule?.listen) return;
    const unchanged = () => {
      if (this.ended) return false;
      const latest = this.vault.rule(chatId);
      return latest?.updatedAt === rule.updatedAt && latest.listen === rule.listen
        && latest.retain === rule.retain && latest.send === rule.send && latest.listenId === rule.listenId;
    };
    const suffix = '/' + encodeURIComponent(chatId);
    const options = { signal: this.stop.signal };
    let problem: Rule['error'];
    try {
      let chat;
      try { chat = catalogChat(await this.api.json(chatCatalogs.recent + suffix, options), this.id, 'recent'); }
      catch (error) {
        if (!(error instanceof WxApiError) || error.status !== 404) throw error;
        const source = chatId.endsWith('@chatroom') ? 'groups' : 'contacts';
        chat = catalogChat(await this.api.json(chatCatalogs[source] + suffix, options), this.id, source);
      }
      if (chat?.id !== chatId) problem = 'thread_unverified';
    } catch (error) {
      if (!(error instanceof WxApiError) || error.status !== 404) {
        if (unchanged()) this.vault.putRule({ ...rule, nextCheck: now + 60_000 });
        return;
      }
      problem = 'thread_missing';
    }
    if (!unchanged()) return;
    if (problem) {
      const failures = rule.failures + 1;
      this.vault.putRule({ ...rule, failures, error: problem,
        nextCheck: failures > ruleIntervals.length ? Number.MAX_SAFE_INTEGER : now + ruleIntervals[failures - 1]! });
      if (rule.error !== problem) this.vault.addEvent('rule-invalid:' + chatId + ':' + now,
        { kind: 'rule_invalid', chatId, state: problem, time: now }, now, rule.listenId);
      return;
    }
    this.vault.putRule({ ...rule, error: undefined, failures: 0, nextCheck: now + 10 * 60_000 });
    if (rule.error) this.vault.addEvent('rule-restored:' + chatId + ':' + now,
      { kind: 'rule_restored', chatId, time: now }, now, rule.listenId);
  }

  private async receiveEvents() {
    const after = this.vault.getMeta<string | null>('eventCursor') ?? null;
    const fetchPage = (cursor: string | null) => this.api.json('/events', { signal: this.stop.signal,
      query: cursor === null ? { newest: true, limit: eventRecoveryLimit } : { after: cursor, limit: eventPageLimit } });
    let cursorExpired = false;
    let data: unknown;
    try {
      data = await fetchPage(after);
    } catch (error) {
      if (this.ended || after === null || !(error instanceof WxApiError) || error.code !== 'event_cursor_expired') return;
      cursorExpired = true;
      try { data = await fetchPage(null); } catch { return; }
    }
    if (this.ended) return;
    const page = record(data);
    if (typeof page.nextCursor !== 'string' || !nativeCursor.test(page.nextCursor) || !Array.isArray(page.items)
      || page.items.length > (after === null || cursorExpired ? eventRecoveryLimit : eventPageLimit)) return;
    if (page.items.length && (!await this.check(true) || this.ended || this.state !== 'online')) return;
    const now = this.now();
    const reads = [];
    const recalls = [];
    let previous = after === null || cursorExpired ? '0' : after;
    for (const raw of page.items) {
      const event = record(raw);
      if (typeof event.cursor !== 'string' || !nativeCursor.test(event.cursor) || BigInt(event.cursor) <= BigInt(previous)) return;
      previous = event.cursor;
      const read = this.messageRead(event, now);
      if (read) reads.push(read);
      const recall = this.messageRecall(event, now);
      if (recall) recalls.push(recall);
    }
    if (page.nextCursor !== previous) return;
    this.vault.queueMessageReads(after, previous, reads, now, cursorExpired, recalls);
  }

  private messageRead(event: Record<string, unknown>, now: number): MessageRead | undefined {
    if (event.kind !== 'message.committed') return;
    const data = record(event.data);
    if (!validNativeId(data.messageId) || typeof data.threadId !== 'string' || !chatIdSchema.safeParse(data.threadId).success
      || data.catchUp === true || data.origin !== 'live' || data.direction !== 'incoming') return;
    const rule = this.vault.rule(data.threadId);
    const occurred = typeof event.createdAt === 'string' ? Date.parse(event.createdAt) : NaN;
    if (!rule?.listen || !rule.listenId || rule.error || !Number.isFinite(occurred) || occurred < (rule.listenSince ?? rule.updatedAt)
      || occurred > now || !this.vault.withinRetention(occurred, now)) return;
    return { chatId: rule.chatId, messageId: data.messageId, occurred, listenId: rule.listenId, retainId: rule.retainId };
  }

  private messageRecall(event: Record<string, unknown>, now: number): ObservedRecall | undefined {
    if (event.kind !== 'message.recalled' || (event.accountId !== undefined && event.accountId !== this.id)) return;
    const data = record(event.data);
    const chat = chatIdSchema.safeParse(data.threadId);
    if (!chat.success || (data.accountId !== undefined && data.accountId !== this.id)
      || !validServerMessageId(data.serverId)
      || (data.messageId !== undefined && !validNativeId(data.messageId))) return;
    const observed = typeof event.createdAt === 'string' ? Date.parse(event.createdAt) : NaN;
    const recalled = typeof data.recalledAt === 'string' ? Date.parse(data.recalledAt) : observed;
    const occurred = Math.min(observed, recalled);
    const rule = this.vault.rule(chat.data);
    if (!rule?.listen || !rule.listenId || rule.error || !Number.isSafeInteger(occurred)
      || observed > now || occurred < (rule.listenSince ?? rule.updatedAt) || !this.vault.withinRetention(occurred, now)) return;
    return { chatId: chat.data, serverId: data.serverId, messageId: validNativeId(data.messageId) ? data.messageId : undefined,
      occurred, listenId: rule.listenId };
  }

  private async readMessage(read: PendingMessageRead) {
    const now = this.now();
    if (this.ended || this.state !== 'online') return;
    if (!this.vault.messageReadPolicy(read, now)) return this.vault.finishMessageRead(read, now);
    let raw: Record<string, unknown>;
    try {
      raw = record(await this.api.json('/messages/' + encodeURIComponent(read.messageId), { signal: this.stop.signal }));
    } catch (error) {
      if (this.ended) return;
      if (error instanceof WxApiError && error.code === 'message_recalled') {
        this.vault.finishMessageRead(read, this.now());
      } else if (error instanceof WxApiError && error.status === 413) {
        this.vault.finishMessageRead(read, this.now(), undefined, 'message_read_invalid');
      } else this.vault.retryMessageRead(read, this.now());
      return;
    }
    if (this.ended || !await this.check(true) || this.ended || this.state !== 'online') return;
    if (raw.recall) return this.vault.finishMessageRead(read, this.now());
    const item = localMessage(raw);
    if ((raw.accountId !== undefined && raw.accountId !== this.id) || !item || item.chatId !== read.chatId
      || item.id !== read.messageId || item.direction === 'outgoing') {
      return this.vault.finishMessageRead(read, this.now(), undefined, 'message_read_invalid');
    }
    this.vault.finishMessageRead(read, this.now(), item);
  }

  mayReturnMessage(value: unknown, now = this.now()) {
    const raw = record(value);
    if (raw.accountId !== undefined && raw.accountId !== this.id) return false;
    const message = localMessage(raw);
    if (!message) return false;
    const saved = this.vault.savedMessage(message.id, now);
    const received = saved?.message.chatId === message.chatId ? saved.received : Date.parse(message.createdAt);
    return received <= now + 60_000 && (Boolean(saved?.message.chatId === message.chatId && saved.retained)
      || this.vault.withinRetention(received, now));
  }
}

export class WechatAccounts {
  readonly primary: WxAccount;
  readonly entries = new Map<string, WxAccount>();

  constructor(config: WxConfig, now: () => number) {
    const management = config.management!;
    this.primary = new WxAccount(config.accountId, '当前已接入微信', config.endpoint, config.tokenFile,
      config.sendWhitelist, management, now);
    this.entries.set(this.primary.id, this.primary);
    try {
      for (const account of management.additionalAccounts) {
        this.entries.set(account.accountId, new WxAccount(account.accountId, account.label ?? account.accountId,
          config.endpoint, account.tokenFile, [], management, now));
      }
    } catch (error) {
      this.close();
      throw error;
    }
  }

  start() { for (const account of this.entries.values()) account.start(); }
  close() { for (const account of this.entries.values()) account.close(); }
}
