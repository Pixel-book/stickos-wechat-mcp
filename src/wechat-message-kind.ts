export const messageKinds = ['text', 'image', 'voice', 'video', 'sticker', 'file', 'link', 'mini_program',
  'forwarded', 'quote', 'recalled', 'system', 'nudge', 'location', 'contact_card', 'announcement', 'file_upload_notice', 'unknown'] as const;

export type MessageKind = typeof messageKinds[number];
type NativeMessage = { type?: unknown; appMessageType?: unknown; recall?: unknown; link?: unknown; body?: unknown };

export const mediaMessageKinds = new Set<MessageKind>(['image', 'voice', 'video', 'sticker', 'file', 'link']);
const nativeTypes = new Map<number, MessageKind>([[1, 'text'], [3, 'image'], [34, 'voice'], [42, 'contact_card'], [43, 'video'],
  [47, 'sticker'], [48, 'location'], [62, 'video'], [10000, 'system'], [10002, 'system']]);
const appTypes = new Map<number, MessageKind>([[1, 'text'], [5, 'link'], [6, 'file'], [8, 'sticker'], [17, 'location'], [19, 'forwarded'],
  [33, 'mini_program'], [36, 'mini_program'], [51, 'link'], [57, 'quote'], [74, 'file_upload_notice'], [87, 'announcement']]);

export const appMessageKinds = new Set<MessageKind>([...appTypes.values(), 'video']);

export function messageKind(item: NativeMessage): MessageKind {
  const type = Number(item.type);
  const subtype = type === 49 ? appTypes.get(Number(item.appMessageType)) : undefined;
  if (item.recall) return 'recalled';
  if (type === 10000 && typeof item.body === 'string' && item.body.length <= 512
    && /^(?:我|你|[「“"『][^<>\r\n]{1,100}[」”"』])\s*拍了拍\s*(?:自己|[「“"『][^<>\r\n]{1,100}[」”"』])/u.test(item.body)) return 'nudge';
  return nativeTypes.get(type) ?? subtype ?? (item.link ? 'link' : 'unknown');
}

export function isChannelsVideo(item: NativeMessage) {
  return !item.recall && item.type === 49 && item.appMessageType === 51 && typeof item.body === 'string'
    && (item.body === '[Channels video]' || item.body.startsWith('[Channels video] '));
}

export function matchesMessageKinds(item: NativeMessage, kinds: readonly MessageKind[]) {
  return kinds.includes(messageKind(item)) || kinds.includes('video') && isChannelsVideo(item);
}
