import { Client } from '@modelcontextprotocol/sdk/client/index.js';
import { StreamableHTTPClientTransport } from '@modelcontextprotocol/sdk/client/streamableHttp.js';
import { readBearer } from './config.js';
import type { WxManagementConfig } from './config.js';
import type { WechatAccounts, WxAccount } from './wechat-account.js';
import { limitedBody, record } from './wechat-api.js';
import type { WxLogin } from './wechat-login.js';
import { notificationStateKey } from './wechat-vault.js';
import type { LocalEvent, NotificationProgress, NotificationState, WxVault } from './wechat-vault.js';

const noticeLifetime = 10 * 60_000;
const receiptInterval = 15_000;
const retryDelays = [30_000, 90_000, 5 * 60_000];
const deliveryId = /^[a-f0-9]{64}$/;
const relayStates = new Map<string, NotificationState>([
  ['pending', 'queued'], ['in_flight', 'queued'], ['provider_accepted', 'provider_accepted'],
  ['delivery_unknown', 'delivery_unknown'], ['suppressed', 'paused'], ['cancelled', 'paused'],
  ['expired', 'expired'], ['failed', 'failed'],
]);
const connectionText = new Map([
  ['network_error', '微信客户端连接异常。'],
  ['daemon_unavailable', '微信客户端暂时无法连接。'],
  ['reconnecting', '微信客户端仍在重连。'],
  ['native_access_denied', '微信客户端的本机授权异常。'],
  ['account_changed', '微信账号与已绑定身份不一致，读取和发送已暂停。'],
  ['login_required', '微信需要恢复登录。'],
]);
type Handoff = { state: NotificationState; id?: string };

export function notificationStatus(vault: WxVault, enabled: boolean) {
  if (!enabled) return { state: 'disabled' as const };
  const last = vault.getMeta<NotificationProgress>(notificationStateKey)?.last;
  return last ? { state: last.state, time: new Date(last.time).toISOString() } : { state: 'watching' as const };
}

export class WxNotifications {
  private readonly endpoint: URL;
  private readonly receiptEndpoint: URL;
  private readonly token: string;
  private readonly accounts: WxAccount[];
  private readonly stop = new AbortController();
  private timer?: ReturnType<typeof setInterval>;
  private running = false;

  constructor(config: NonNullable<WxManagementConfig['notifications']>, accounts: WechatAccounts,
    private readonly login: WxLogin, private readonly origin: string, private readonly now: () => number) {
    this.endpoint = new URL('/v1/messages', config.endpoint);
    this.receiptEndpoint = new URL('/mcp', config.endpoint);
    this.token = readBearer(config.tokenFile);
    this.accounts = config.accountIds.map(id => accounts.entries.get(id)!);
  }

  start() {
    this.timer = setInterval(() => { void this.poll(); }, 5_000);
    this.timer.unref();
  }

  close() {
    this.stop.abort();
    clearInterval(this.timer);
  }

  async poll() {
    if (this.running || this.stop.signal.aborted) return;
    this.running = true;
    try {
      await Promise.allSettled(this.accounts.map(account => this.process(account)));
    } finally { this.running = false; }
  }

  private describe(account: WxAccount, event: LocalEvent, connection: string, now: number) {
    const login = this.login.current(account);
    const inLogin = login && login.expiresAt > now && ['preparing', 'awaiting_scan', 'awaiting_approval'].includes(login.state);
    const until = event.time + noticeLifetime;
    if (event.kind === 'login' && event.state === 'awaiting_scan' && connection === 'login_required' && login?.qrAvailable
      && event.validUntil === login.expiresAt && event.validUntil > now + 10_000) {
      return { text: '微信登录二维码已准备好，请在管理页扫码。', due: event.time, until: event.validUntil };
    }
    if (event.kind === 'rule_invalid' && event.chatId && event.state && account.vault.rule(event.chatId)?.error === event.state) {
      return { text: '有一个会话暂时无法监听，请在管理页查看原因。', due: event.time, until };
    }
    if (event.kind === 'event_gap') {
      return { text: '微信监听出现断点，管理页可查看记录。', due: event.time, until };
    }
    if (event.kind !== 'connection' || !event.state) return;
    if (event.state === 'auto_login_paused' && this.login.automaticPreparationPaused(account) && connection === 'login_required') {
      return { text: '微信自动恢复次数已用完，请在管理页处理。', due: event.time, until };
    }
    if (event.state !== connection || (connection === 'login_required' && inLogin)) return;
    const transition = account.vault.getMeta<{ state: string; since: number }>('connection');
    if (transition?.state === connection && transition.since !== event.time) return;
    const text = connectionText.get(connection);
    if (text) {
      let delay = 30_000;
      if (connection === 'reconnecting') delay = 90_000;
      if (connection === 'login_required' && this.login.config?.autoPrepare) delay = 75_000;
      return { text, due: event.time + delay, until };
    }
  }

  private async process(account: WxAccount) {
    const stored = account.vault.getMeta<NotificationProgress>(notificationStateKey);
    const current = stored?.receipt && stored.receipt.nextAt <= this.now()
      ? await this.refreshReceipt(account, stored.receipt) : stored ?? { after: 0, nextAt: 0 };
    if (this.stop.signal.aborted || !current) return;
    const now = this.now();
    const connection = account.status().state;
    if (connection === 'checking') return;
    if (current.nextAt > now) return;
    const page = account.vault.events(current.after, 100, now, now - noticeLifetime);
    for (const event of page.items) {
      const notice = this.describe(account, event, connection, now);
      if (!notice || notice.until <= now) continue;
      if (notice.due > now) {
        account.vault.setMeta(notificationStateKey, { ...current, after: event.cursor - 1, nextAt: notice.due } satisfies NotificationProgress);
        return;
      }
      const pending = current.pending?.cursor === event.cursor ? current.pending : undefined;
      const attempts = pending?.attempts ?? 0;
      const expiresAt = pending?.expiresAt ?? notice.until;
      if (expiresAt <= now) continue;
      if (attempts >= retryDelays.length) {
        this.finish(account, event.cursor, { state: 'failed' }, expiresAt);
        return;
      }
      account.vault.setMeta(notificationStateKey, { ...current, after: event.cursor - 1, nextAt: now + retryDelays[attempts]!,
        pending: { cursor: event.cursor, attempts: attempts + 1, expiresAt } } satisfies NotificationProgress);
      const key = account.vault.keyed('notification', JSON.stringify([event.cursor, event.time, event.state, this.origin]));
      const result = await this.send(notice.text, key, expiresAt);
      if (!this.stop.signal.aborted && (result !== 'retry' || attempts + 1 === retryDelays.length)) {
        this.finish(account, event.cursor, result === 'retry' ? { state: 'failed' } : result, expiresAt);
      }
      return;
    }
    if (current.after !== page.nextCursor || current.pending) {
      account.vault.setMeta(notificationStateKey, { ...current, after: page.nextCursor, nextAt: 0, pending: undefined } satisfies NotificationProgress);
    }
  }

  private finish(account: WxAccount, cursor: number, { state, id }: Handoff, expiresAt: number) {
    const time = this.now();
    const cooldown = state === 'auth_failed' || state === 'failed' ? 5 * 60_000 : 60_000;
    const receipt = state === 'queued' && id ? { id, expiresAt, nextAt: Math.min(expiresAt, time + 5_000), failures: 0 } : undefined;
    account.vault.setMeta(notificationStateKey, { after: cursor, nextAt: time + cooldown,
      last: { state, time }, receipt } satisfies NotificationProgress);
  }

  private async refreshReceipt(account: WxAccount, receipt: NonNullable<NotificationProgress['receipt']>) {
    const state = receipt.expiresAt <= this.now() ? 'receipt_unavailable' : await this.readReceipt(receipt);
    if (this.stop.signal.aborted) return;
    const current = account.vault.getMeta<NotificationProgress>(notificationStateKey);
    if (current?.receipt?.id !== receipt.id) return current;
    const time = this.now();
    const failures = state === undefined ? receipt.failures + 1 : 0;
    const terminal = state === 'queued' ? undefined : state;
    if (terminal || failures >= 3 || time >= receipt.expiresAt) {
      return this.saveReceiptProgress(account, { ...current, receipt: undefined, last: { state: terminal ?? 'receipt_unavailable', time } });
    }
    return this.saveReceiptProgress(account, { ...current, receipt: { ...receipt, failures,
      nextAt: Math.min(receipt.expiresAt, time + receiptInterval) } });
  }

  private saveReceiptProgress(account: WxAccount, progress: NotificationProgress) {
    account.vault.setMeta(notificationStateKey, progress);
    return progress;
  }

  private async readReceipt(receipt: NonNullable<NotificationProgress['receipt']>) {
    const client = new Client({ name: 'stickos-notification-receipts', version: '1.0.0' });
    const signal = AbortSignal.any([this.stop.signal, AbortSignal.timeout(4_000)]);
    try {
      await client.connect(new StreamableHTTPClientTransport(this.receiptEndpoint, { requestInit: {
        redirect: 'error', headers: { Authorization: 'Bearer ' + this.token },
      } }), { signal });
      const result = await client.callTool({ name: 'relay_delivery', arguments: { delivery_id: receipt.id } }, undefined, { signal });
      if (result.isError) return;
      const content = Array.isArray(result.content) ? result.content : [];
      const text = content.map(record).find(item => item.type === 'text')?.text;
      const value = record(result.structuredContent ?? (typeof text === 'string' && text.length <= 4096 ? JSON.parse(text) : {}));
      if (value.id === receipt.id && value.topic === 'development.status' && value.expires_ms === receipt.expiresAt
        && typeof value.state === 'string') return relayStates.get(value.state);
    } catch { /* A receipt lookup never resubmits a notification. */ }
    finally { await client.close().catch(() => undefined); }
  }

  private async send(text: string, key: string, expiresAt: number): Promise<Handoff | 'retry'> {
    try {
      const response = await fetch(this.endpoint, { method: 'POST', redirect: 'error',
        headers: { Authorization: 'Bearer ' + this.token, 'Content-Type': 'application/json' },
        body: JSON.stringify({ topic: 'development.status', text: 'StickOS 微信 · ' + text + '\n' + this.origin + '/wechat/manage',
          idempotency_key: key, expires_ms: expiresAt }),
        signal: AbortSignal.any([this.stop.signal, AbortSignal.timeout(4_000)]),
      });
      if (response.status === 401 || response.status === 403) {
        await response.body?.cancel().catch(() => undefined);
        return { state: 'auth_failed' };
      }
      if (response.status >= 500 || response.status === 429) {
        await response.body?.cancel().catch(() => undefined);
        return 'retry';
      }
      const body = record(JSON.parse((await limitedBody(response, 4096)).toString('utf8')));
      if (body.error === 'queue_rate_limited') return 'retry';
      if (!response.ok) return { state: 'failed' };
      if (typeof body.id !== 'string' || !deliveryId.test(body.id)) return 'retry';
      return { state: relayStates.get(String(body.state)) ?? 'failed', id: body.id };
    } catch { return 'retry'; }
  }
}
