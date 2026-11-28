import { createHmac } from 'node:crypto';
import { isIP } from 'node:net';
import { INVALID_PARAMS, ProtocolError } from '@modelcontextprotocol/server';
import type { Server, ServerCapabilities } from '@modelcontextprotocol/server';
import { z } from 'zod';
import { chatIdSchema } from './config.js';
import { matchesSecret, newToken, sha256 } from './credentials.js';
import type { Principal, Resource } from './oauth.js';
import type { State } from './state.js';
import { validNativeId } from './wechat-account.js';
import type { WxAccount } from './wechat-account.js';
import { postEventWebhook } from './wechat-event-transport.js';
import type { WebhookPost } from './wechat-event-transport.js';
import type { LocalEvent, WxWebhookEvent, WxWebhookSubscription } from './wechat-vault.js';

const eventNames = ['wechat.message.received', 'wechat.message.recalled', 'wechat.connection.changed'] as const;
const connectionStates = ['online', 'network_error', 'daemon_unavailable', 'native_access_denied',
  'login_required', 'reconnecting', 'account_changed', 'auto_login_paused'] as const;
const chatIdProperty = { type: 'string', description: '管理页已明确开启监听的稳定会话 ID' };
const noArguments = { type: 'object', properties: {}, additionalProperties: false };
const chatArguments = { ...noArguments, properties: { chatId: chatIdProperty }, required: ['chatId'] };
const eventDefinitions = [
  { name: eventNames[0], description: '已授权监听的会话在本机收到消息。通知含会话和消息编号。',
    inputSchema: chatArguments, payloadSchema: { ...chatArguments, properties: { ...chatArguments.properties, messageId: { type: 'string' } },
      required: ['chatId', 'messageId'] } },
  { name: eventNames[1], description: '已授权监听的会话收到撤回事件。通知含会话编号和撤回前副本是否可查。',
    inputSchema: chatArguments, payloadSchema: { ...chatArguments, properties: { ...chatArguments.properties, originalAvailable: { type: 'boolean' } },
      required: ['chatId', 'originalAvailable'] } },
  { name: eventNames[2], description: '首次订阅收到当前微信连接状态，之后仅在状态变化时通知。',
    inputSchema: noArguments, payloadSchema: { ...noArguments, properties: { state: { type: 'string', enum: connectionStates },
      initial: { type: 'boolean', description: '首次订阅的连接状态' } }, required: ['state'] } },
].map(event => ({ ...event, delivery: ['webhook'] }));

const callbackSchema = z.object({ mode: z.literal('webhook'), url: z.string().max(2048) });
const eventSelector = z.object({ name: z.enum(eventNames), arguments: z.strictObject({ chatId: chatIdSchema.optional() }).optional() });
const subscribeParams = eventSelector.extend({
  delivery: callbackSchema.extend({ secret: z.string().max(96) }),
  ttlMs: z.number().int().positive().max(Number.MAX_SAFE_INTEGER).nullable().optional(),
  cursor: z.string().max(256).nullable().optional(),
});
const unsubscribeParams = eventSelector.extend({ delivery: callbackSchema });
type EventSelector = z.infer<typeof eventSelector>;
type Subscribe = z.infer<typeof subscribeParams>;

const day = 24 * 60 * 60_000;
const defaultLifetime = 3 * day;
const verifiedLifetime = 15 * 60_000;
const rotationWindow = 2 * 60_000;
const retryDelays = [5_000, 30_000, 120_000, 300_000];
const maxSubscriptions = 16;
const maxConcurrent = 4;
const sendInterval = 2_000;

function signingKey(secret: string) {
  const encoded = /^whsec_([A-Za-z0-9+/]+={0,2})$/.exec(secret)?.[1];
  if (!encoded) return;
  const key = Buffer.from(encoded, 'base64');
  if (key.length >= 24 && key.length <= 64 && [key.toString('base64'), key.toString('base64').replace(/=+$/, '')].includes(encoded)) return key;
}

function signedHeaders(subscription: WxWebhookSubscription, id: string, body: string, now: number, rotation: boolean) {
  const timestamp = String(Math.floor(now / 1000));
  const sign = (secret: string) => 'v1,' + createHmac('sha256', signingKey(secret)!).update(id + '.' + timestamp + '.' + body).digest('base64');
  const previous = subscription.previousSecret;
  const signature = sign(subscription.secret) + (rotation && previous && previous.until > now ? ' ' + sign(previous.secret) : '');
  return { 'Content-Type': 'application/json', 'webhook-id': id, 'webhook-timestamp': timestamp,
    'webhook-signature': signature, 'X-MCP-Subscription-Id': subscription.id };
}

function callbackError(reason: string) {
  return new ProtocolError(-32015, '回调验证失败。', { reason });
}

function matchingPayload(subscription: WxWebhookSubscription, event: LocalEvent) {
  if (subscription.chatId !== event.chatId) return;
  if (event.kind === 'connection' && subscription.name === eventNames[2] && connectionStates.some(state => state === event.state)) {
    return { state: event.state! };
  }
  if (event.kind === 'message' && subscription.name === eventNames[0] && validNativeId(event.messageId)) {
    return { chatId: subscription.chatId!, messageId: event.messageId };
  }
  if (event.kind === 'message_recalled' && subscription.name === eventNames[1]) {
    return { chatId: subscription.chatId!, originalAvailable: event.state === 'recall_copy_available' };
  }
}

export class WxEventWebhooks {
  private readonly origins: Set<string>;
  private readonly stop = new AbortController();
  private readonly verifying = new Map<string, AbortController>();
  private readonly observedOrigins = new Set<string>();
  private observationUntil = 0;
  private timer?: ReturnType<typeof setInterval>;
  private running = false;

  constructor(origins: readonly string[], private readonly account: WxAccount, private readonly resource: Resource,
    private readonly state: State, private readonly now: () => number, private readonly post: WebhookPost = postEventWebhook) {
    this.origins = new Set(origins);
  }

  start() {
    if (this.timer || this.stop.signal.aborted) return;
    this.timer = setInterval(() => { void this.poll().catch(() => console.error('微信事件投递检查未完成')); }, sendInterval);
    this.timer.unref();
  }

  close() {
    this.stop.abort();
    clearInterval(this.timer);
  }

  register(server: Server, principal: Principal) {
    const capabilities: ServerCapabilities & { events: object } = { events: {} };
    server.registerCapabilities(capabilities);
    server.setRequestHandler('events/list', { params: z.object({}).optional() }, () => ({ events: this.origins.size ? eventDefinitions : eventDefinitions.slice(2) }));
    server.setRequestHandler('events/subscribe', { params: subscribeParams }, (params, context) => this.subscribe(params, principal, context.mcpReq.signal));
    server.setRequestHandler('events/unsubscribe', { params: unsubscribeParams }, (params) => {
      const url = this.callback(params.delivery.url);
      const chatId = this.chat(params);
      const id = this.account.vault.webhookSubscriptionId(principal.grantId, params.name, chatId, url.href);
      this.verifying.get(id)?.abort();
      this.account.vault.removeWebhookSubscription(id);
      return {};
    });
  }

  status() {
    const subscriptions = this.account.vault.webhookSubscriptions().filter(item => this.eligible(item));
    const last = subscriptions.flatMap(item => item.lastDelivery ? [item.lastDelivery] : [])
      .sort((a, b) => b.time - a.time)[0];
    return { active: subscriptions.length, ...(last ? { lastDelivery: last.state, time: new Date(last.time).toISOString() } : {}) };
  }

  private callback(value: string) {
    let url: URL;
    try { url = new URL(value); } catch { throw callbackError('url_invalid'); }
    if (!value.startsWith('https://') || /[\s\\#]/.test(value) || url.username || url.password || url.port
      || url.hostname.length > 253 || !url.hostname.includes('.') || url.hostname.endsWith('.')
      || isIP(url.hostname)) throw callbackError('origin_not_allowed');
    return url;
  }

  private observeOrigin(url: URL, principal: Principal, now: number) {
    if (this.observationUntil <= now) {
      this.observedOrigins.clear();
      this.observationUntil = now + verifiedLifetime;
    }
    if (this.observedOrigins.has(url.origin) || this.observedOrigins.size >= maxConcurrent) return;
    this.observedOrigins.add(url.origin);
    console.info(JSON.stringify({ event: 'wechat_event_callback_discovery', origin: url.origin,
      client: sha256(principal.clientId).slice(0, 12) }));
  }

  private chat(selection: EventSelector) {
    const chatId = selection.arguments?.chatId;
    const requiresChat = selection.name !== eventNames[2];
    if (requiresChat !== Boolean(chatId)) throw new ProtocolError(INVALID_PARAMS, '消息事件需要 chatId。连接事件无需会话。');
    return chatId;
  }

  private grant(id: string) {
    const grant = this.state.getGrant(id);
    return grant?.revoked === null && grant.expires > this.now() && grant.resource === this.resource.url
      && grant.scope.split(/\s+/).includes(this.resource.requiredScope) ? grant : undefined;
  }

  private eligible(item: WxWebhookSubscription) {
    if (this.stop.signal.aborted || item.expires <= this.now() || !this.grant(item.grantId)
      || !this.origins.has(new URL(item.callback).origin)) return false;
    if (!item.chatId) return true;
    const policy = this.account.vault.rule(item.chatId);
    return !!policy?.listen && policy.listenId === item.listenId;
  }

  private ready(item: WxWebhookSubscription) {
    return !item.chatId || this.account.identityVerified && !this.account.vault.rule(item.chatId)?.error;
  }

  private async subscribe(params: Subscribe, principal: Principal, signal: AbortSignal) {
    const url = this.callback(params.delivery.url);
    if (this.origins.size && !this.origins.has(url.origin)) throw callbackError('origin_not_allowed');
    const chatId = this.chat(params);
    const secret = params.delivery.secret;
    if (!signingKey(secret)) throw new ProtocolError(INVALID_PARAMS, '回调签名密钥格式不正确。');
    const now = this.now();
    const grant = this.grant(principal.grantId);
    const vault = this.account.vault;
    const policy = chatId ? vault.rule(chatId) : undefined;
    if (!grant || (chatId && (!policy?.listen || !policy.listenId || policy.error))) {
      throw new ProtocolError(INVALID_PARAMS, '请先在管理页为该会话开启监听。');
    }
    if (!this.origins.size) {
      if (params.name === eventNames[2]) this.observeOrigin(url, principal, now);
      throw callbackError('origin_not_allowed');
    }
    const id = vault.webhookSubscriptionId(grant.id, params.name, chatId, url.href);
    const current = vault.webhookSubscription(id);
    const previous = current && this.eligible(current) ? current : undefined;
    const active = vault.webhookSubscriptions().filter(item => this.eligible(item)).length;
    if ((!previous && active + this.verifying.size >= maxSubscriptions) || this.verifying.has(id)
      || this.verifying.size >= maxConcurrent) throw callbackError('busy');

    const expires = Math.min(grant.expires, now + Math.min(params.ttlMs ?? defaultLifetime, defaultLifetime));
    const draft: WxWebhookSubscription = { id, revision: newToken(18), grantId: grant.id, name: params.name, chatId,
      listenId: policy?.listenId, callback: url.href, secret, started: previous?.started ?? now,
      expires, after: previous?.after ?? vault.latestEventCursor(), verifiedUntil: previous?.verifiedUntil ?? 0,
      attempts: previous?.attempts ?? 0, retryAt: previous?.retryAt ?? 0 };
    const pending = new AbortController();
    const stop = AbortSignal.any([signal, this.stop.signal, pending.signal]);
    const allowed = () => !stop.aborted && principal.expires > this.now() && this.eligible(draft)
      && (!chatId || !vault.rule(chatId)?.error);
    this.verifying.set(id, pending);
    try {
      if (previous?.secret !== secret || draft.verifiedUntil <= now) {
        const challenge = newToken();
        const body = JSON.stringify({ type: 'verification', challenge });
        try {
          const response = await this.post(url, body, signedHeaders(draft, 'msg_verification_' + newToken(18), body, this.now(), false), allowed, stop);
          if (response.status < 200 || response.status >= 300) throw callbackError('challenge_failed');
          const echoed: unknown = JSON.parse(response.body).challenge;
          if (typeof echoed !== 'string' || !matchesSecret(echoed, challenge)) throw callbackError('challenge_failed');
        } catch {
          throw callbackError('challenge_failed');
        }
        draft.verifiedUntil = this.now() + verifiedLifetime;
      }
      if (!previous && params.name === eventNames[2] && allowed()) {
        await this.account.check();
        if (!allowed()) throw callbackError('authorization_changed');
        const { state } = this.account.status();
        if (connectionStates.some(value => value === state)) {
          draft.initialStatus = { id: newToken(18), time: this.now(), state };
          draft.after = vault.latestEventCursor();
        }
      }
      if (!allowed()) throw callbackError('authorization_changed');
      const latest = vault.webhookSubscription(id);
      if (previous && latest?.revision === previous.revision) {
        Object.assign(draft, { after: latest.after, retryAt: latest.retryAt, attempts: latest.attempts,
          lastDelivery: latest.lastDelivery, initialStatus: latest.initialStatus });
        if (latest.secret !== secret) draft.previousSecret = { secret: latest.secret, until: this.now() + rotationWindow };
        else if (latest.previousSecret && latest.previousSecret.until > this.now()) draft.previousSecret = latest.previousSecret;
      }
      vault.putWebhookSubscription(draft);
      return { id, refreshBefore: new Date(expires).toISOString(), cursor: null, truncated: false };
    } finally { this.verifying.delete(id); }
  }

  async poll() {
    if (this.running || this.stop.signal.aborted) return;
    this.running = true;
    try {
      const vault = this.account.vault;
      const due = vault.webhookSubscriptions().filter(item => {
        if (!this.eligible(item)) { vault.removeWebhookSubscription(item.id); return false; }
        if (item.previousSecret && item.previousSecret.until <= this.now()) {
          item.previousSecret = undefined;
          vault.putWebhookSubscription(item);
        }
        return item.retryAt <= this.now() && this.ready(item);
      }).sort((a, b) => a.retryAt - b.retryAt).slice(0, maxConcurrent);
      await Promise.allSettled(due.map(item => this.deliver(item)));
    } finally { this.running = false; }
  }

  private async deliver(item: WxWebhookSubscription) {
    const vault = this.account.vault;
    const now = this.now();
    const permitted = () => this.eligible(item) && this.ready(item) && vault.webhookSubscription(item.id)?.revision === item.revision;
    if (!permitted()) return;
    const initial = item.initialStatus;
    const page = initial ? undefined : vault.events(item.after, 50, now, item.started - 1);
    const match = page?.items.map(event => ({ event, data: matchingPayload(item, event) })).find(entry => entry.data);
    if (!initial && !match) {
      vault.putWebhookSubscription({ ...item, after: page?.nextCursor ?? item.after, retryAt: now + sendInterval });
      return;
    }
    const after = match?.event.cursor ?? item.after;
    const occurred = initial?.time ?? match!.event.time;
    const data = initial ? { state: initial.state, initial: true } : match!.data;
    const eventId = 'evt_' + sha256(JSON.stringify([item.id, initial?.id ?? after]));
    const body = JSON.stringify({ eventId, name: item.name, timestamp: new Date(occurred).toISOString(), data, cursor: null });
    let status = 0;
    let retryAfter: string | undefined;
    try {
      const sendable = () => permitted() && vault.withinRetention(occurred, this.now());
      ({ status, retryAfter } = await this.post(new URL(item.callback), body, signedHeaders(item, eventId, body, now, true), sendable, this.stop.signal));
    } catch { /* Network failures become a bounded retry. */ }
    if (!permitted()) return;
    if (status === 410) { vault.removeWebhookSubscription(item.id); return; }
    const time = this.now();
    const success = status >= 200 && status < 300;
    const transient = status === 0 || status === 408 || status === 425 || status === 429 || status >= 500;
    const delay = transient ? retryDelays[item.attempts] : undefined;
    if (delay !== undefined) {
      const seconds = retryAfter && /^\d{1,5}$/.test(retryAfter) ? Number(retryAfter) : 0;
      vault.putWebhookSubscription({ ...item, attempts: item.attempts + 1, retryAt: time + Math.max(delay, Math.min(seconds * 1000, 300_000)),
        lastDelivery: { state: 'retrying', time } });
    } else {
      vault.putWebhookSubscription({ ...item, initialStatus: undefined, after, attempts: 0, retryAt: time + sendInterval,
        lastDelivery: { state: success ? 'accepted' : 'failed', time } });
    }
  }
}
