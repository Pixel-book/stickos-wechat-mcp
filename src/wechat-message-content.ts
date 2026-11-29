import { chatIdSchema } from './config.js';
import { validNativeId, validServerMessageId } from './wechat-account.js';
import { record } from './wechat-api.js';
import { forwardedPreview } from './wechat-forwarded.js';
import { isChannelsVideo, mediaMessageKinds, messageKind } from './wechat-message-kind.js';
import type { MessageKind } from './wechat-message-kind.js';

const text = (value: unknown, maximum = 2048) => typeof value === 'string' && value.length
  ? value.replace(/[\u0000\u202a-\u202e\u2066-\u2069]/gu, '').slice(0, maximum) : undefined;
export const searchSnippetLimit = 160;

function searchSnippet(value: string, keyword?: RegExp) {
  const match = keyword?.exec(value);
  let start = 0;
  if (match) {
    const padding = Math.min(32, Math.max(0, searchSnippetLimit - [...match[0]].length));
    const previous = value.slice(Math.max(0, match.index - padding * 2), match.index);
    start = match.index - [...previous].slice(-padding).join('').length;
  }
  const excerpt = [...value.slice(start, start + searchSnippetLimit * 2)].slice(0, searchSnippetLimit).join('');
  return { snippet: text(excerpt), ...(start > 0 || start + excerpt.length < value.length ? { snippetTruncated: true } : {}) };
}

export function compactMessageSearch<T extends { items: unknown[] }>(page: T, keyword?: string) {
  const literal = keyword ? new RegExp(keyword.replace(/[.*+?^${}()|[\]\\]/g, '\\$&'), 'iu') : undefined;
  const items = page.items.map(row => {
    const item = record(row);
    const { id, threadId, createdAt, receivedAt, recalledAt, senderId, direction, type, body } = item;
    const { kind, status, reason, native, media, matchedAttachments, sticker, forwarded, link } = record(item.content);
    const excerpt = kind === 'forwarded' ? record(forwarded).title : body ?? record(link).title;
    return { id, threadId, createdAt, receivedAt, recalledAt, senderId, direction, type,
      ...(typeof excerpt === 'string' ? searchSnippet(excerpt, literal) : {}),
      content: { kind, untrusted: true, status, reason, native, media, matchedAttachments, sticker } };
  });
  return { ...page, items, compact: true };
}

function publicLink(value: unknown) {
  if (typeof value !== 'string' || value.length > 2048 || /[\p{Cc}\s\\]/u.test(value)) return;
  try {
    const url = new URL(value);
    const hostname = url.hostname.toLowerCase().replace(/\.$/, '');
    if (!['https:', 'http:'].includes(url.protocol) || url.username || url.password || url.port
      || !hostname.includes('.') || /^(?:\d+\.)+\d+$/.test(hostname)
      || /\.(?:local|localhost|internal|home|test|invalid)$/.test(hostname)) return;
    return url.href;
  } catch { return; }
}

function linkCard(value: unknown) {
  const native = record(value);
  return { title: text(native.title), description: text(native.description), sourceName: text(native.sourceName, 256),
    url: publicLink(native.url) ?? null, reachability: 'not_checked', ...(Number.isSafeInteger(native.durationSeconds) && Number(native.durationSeconds) >= 0
      ? { durationSeconds: native.durationSeconds } : {}) };
}

function staticLocation(value: unknown) {
  const native = record(value);
  const { latitude, longitude } = native;
  if (typeof latitude !== 'number' || !Number.isFinite(latitude) || Math.abs(latitude) > 90
    || typeof longitude !== 'number' || !Number.isFinite(longitude) || Math.abs(longitude) > 180) return;
  return { latitude, longitude, name: text(native.name, 4096) ?? null, address: text(native.address, 4096) ?? null,
    scale: typeof native.scale === 'number' && Number.isInteger(native.scale)
      && native.scale >= -2_147_483_648 && native.scale <= 2_147_483_647 ? native.scale : null,
    mapType: text(native.mapType, 1024) ?? null, poiId: text(native.poiId, 1024) ?? null, coordinateSystem: 'unknown' as const };
}

const noticePrefixes = { 17: '[Location sharing notice]\n', 74: '[File upload notice]\n', 87: '[Group announcement]\n' } as const;

function nativeNotice(subtype: keyof typeof noticePrefixes, body: unknown) {
  const prefix = noticePrefixes[subtype];
  const content = typeof body === 'string' && body.startsWith(prefix) ? text(body.slice(prefix.length), 16_384) : undefined;
  if (subtype === 17) return { kind: 'location_sharing' as const, title: content, liveLocationAvailable: false as const };
  if (subtype === 74) return { kind: 'file_upload' as const, filename: text(content, 512), transferStatus: 'unconfirmed' as const };
  return { kind: 'group_announcement' as const, text: content };
}

export type MissingQuoteOriginal = 'outside_current_page' | 'not_in_recent_history' | 'lookup_unavailable' | 'ambiguous' | 'expired';

export function quotedServerId(reply: Record<string, unknown>) {
  const quote = record(reply.quote);
  if (!reply.recall && quote.state !== 'recalled' && validServerMessageId(quote.serverId)) return quote.serverId;
}

function originalKey(message: Record<string, unknown>) {
  if (!chatIdSchema.safeParse(message.threadId).success || !validServerMessageId(message.serverId)) return;
  return `${String(message.threadId)}:${message.serverId}`;
}

function quotedOriginal(value: Record<string, unknown>, reply: Record<string, unknown>, quote: Record<string, unknown>) {
  const type = value.type;
  if (typeof type !== 'number' || value.id === reply.id || typeof value.createdAt !== 'string' || typeof reply.createdAt !== 'string'
    || !(Date.parse(value.createdAt) <= Date.parse(reply.createdAt))
    || typeof quote.senderId === 'string' && quote.senderId !== value.senderId
    || typeof quote.type === 'number' && quote.type !== type) return;
  return { id: value.id, senderId: text(value.senderId, 256), body: text(value.body, 8192), type, createdAt: value.createdAt,
    ...(mediaMessageKinds.has(messageKind(value))
      ? { media: { chatId: value.threadId, messageId: value.id } } : {}) };
}

function quoteCard(message: Record<string, unknown>, originals: Map<string, Record<string, unknown> | null>, missing: MissingQuoteOriginal) {
  const native = record(message.quote);
  const key = originalKey({ threadId: message.threadId, serverId: native.serverId });
  if (!key) return;
  const candidate = originals.get(key);
  const recalled = native.state === 'recalled' || Boolean(candidate?.recall);
  const original = candidate && !recalled ? quotedOriginal(candidate, message, native) : undefined;
  const state = recalled ? 'recalled' : native.state === 'embedded' ? 'embedded'
    : native.state === 'unsupported' ? 'unsupported' : 'missing';
  return { serverId: native.serverId, state, type: Number.isSafeInteger(native.type) ? native.type : undefined,
    senderId: text(native.senderId, 256), senderName: text(native.senderName, 256),
    originalStatus: original ? 'available' : recalled ? 'recalled' : candidate === null ? 'ambiguous' : missing,
    ...(state !== 'recalled' ? { embeddedText: text(native.embeddedText, 8192),
      embeddedImage: native.embeddedImage === true, embeddedSticker: native.embeddedSticker === true,
      ...(native.embeddedLink ? { embeddedLink: linkCard(native.embeddedLink) } : {}) } : {}),
    ...(original ? { original } : {}) };
}

function messageProjection(kind: MessageKind, type: number | null, subtype: number | null, readable: boolean, media: boolean, suppressed: boolean) {
  if (kind === 'unknown') return { status: 'unsupported', reason: type === null ? 'native_type_missing'
    : type === 49 ? (subtype === null ? 'native_app_subtype_missing' : 'unsupported_native_app_subtype') : 'unsupported_native_type' };
  if (readable || kind === 'recalled') return { status: 'ready' };
  if (media) return { status: 'media_required' };
  return { status: 'partial', reason: suppressed ? 'native_xml_not_readable' : 'native_content_not_projected' };
}

export function describeMessages(rows: unknown[], originalRows = rows, missing: MissingQuoteOriginal = 'outside_current_page',
  { retained = false, includeMedia = true } = {}) {
  const originals = new Map<string, Record<string, unknown> | null>();
  for (const value of originalRows) {
    const item = record(value);
    const key = originalKey(item);
    if (!key || !validNativeId(item.id) || typeof item.type !== 'number') continue;
    originals.set(key, originals.has(key) ? null : item);
  }
  return rows.map(value => {
    const item = record(value);
    const { version: _version, coverage: _coverage, sourceGeneration: _generation, asOfEventCursor: _cursor,
      rawXml: _rawXml, xml: _xml, location: _location, media: _media, ...message } = item;
    const kind = messageKind(item);
    const type = typeof item.type === 'number' && Number.isSafeInteger(item.type) ? item.type : null;
    const subtype = typeof item.appMessageType === 'number' && Number.isSafeInteger(item.appMessageType) ? item.appMessageType : null;
    const sharedText = kind === 'text' && type === 49 && subtype === 1;
    const sharedUrl = sharedText && typeof item.body === 'string' ? publicLink(item.body.trim()) : undefined;
    const link = item.link ? linkCard(item.link) : sharedUrl ? linkCard({ url: sharedUrl }) : undefined;
    const location = kind === 'location' && type === 48 ? staticLocation(item.location) : undefined;
    const notice = !item.recall && type === 49 && (subtype === 17 || subtype === 74 || subtype === 87) ? nativeNotice(subtype, item.body) : undefined;
    const quote = !item.recall && item.quote ? quoteCard(item, originals, missing) : undefined;
    const forward = kind === 'forwarded' ? forwardedPreview(item.body, retained) : undefined;
    const nativeAssetIds = Array.isArray(item.media) ? item.media.slice(0, 40).map(value => record(value).id).filter(validNativeId) : [];
    const allowsMedia = !notice && (mediaMessageKinds.has(kind) || nativeAssetIds.length > 0
      || kind === 'quote' && (quote?.embeddedImage || quote?.embeddedSticker || Boolean(quote?.embeddedLink)));
    const miniProgramTitle = kind === 'mini_program' ? link?.title ?? text(item.body) : undefined;
    const suppressed = (kind !== 'text' || sharedText) && typeof item.body === 'string' && /^\s*<(?:\?xml\b|!?DOCTYPE\b|msg\b|sysmsg\b|appmsg\b)/iu.test(item.body);
    const noticeText = notice?.kind === 'group_announcement' ? notice.text : notice?.kind === 'file_upload' ? notice.filename : notice?.title;
    const readable = Boolean(!suppressed && typeof item.body === 'string' && item.body.trim() || link || quote || forward || location);
    const media = Boolean(allowsMedia && includeMedia);
    const projection = kind === 'quote' && !quote ? { status: 'partial', reason: 'native_quote_not_projected' }
      : notice && !noticeText?.trim() ? { status: 'partial', reason: 'native_notice_not_projected' }
      : kind === 'location' && type === 48 && !location ? { status: 'partial', reason: 'native_location_not_projected' }
      : messageProjection(kind, type, subtype, readable, media, suppressed);
    return { ...message, ...(suppressed ? { body: null } : {}), ...(item.link ? { link } : {}), ...(item.quote ? { quote } : {}),
      ...(Object.hasOwn(item, 'location') ? { location: location ?? null } : {}),
      ...(Object.hasOwn(item, 'media') ? { media: notice ? [] : item.media } : {}),
      content: { kind, untrusted: true, native: { type, subtype }, ...projection,
      ...(media ? { media: { chatId: item.threadId, messageId: item.id,
        ...(nativeAssetIds.length ? { assetIds: [...new Set(nativeAssetIds)] } : {}) } } : {}),
      ...(kind === 'sticker' ? { sticker: { source: type === 49 ? 'shared_sticker' : 'sticker_message',
        mediaStatus: media ? 'query_assets' : 'not_available' } } : {}),
      ...(kind === 'nudge' ? { noticeEvidence: 'native_system_notice_text' } : {}),
      ...(notice ? { notice } : {}), ...(location ? { location } : {}),
      ...(link ? { link } : {}), ...(quote ? { quote } : {}), ...(forward ? { forwarded: forward } : {}),
      ...(isChannelsVideo(item) ? { video: { source: 'wechat_channels' as const } } : {}),
      ...(kind === 'mini_program' ? { title: miniProgramTitle, linkAvailable: Boolean(link?.url),
        miniProgram: { metadataStatus: link?.url ? 'link_available' : miniProgramTitle ? 'title_only' : 'native_unavailable',
          openInWeChat: !link?.url } } : {}) } };
  });
}
