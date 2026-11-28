import { storedMessageBodyLimit } from './wechat-account.js';

export const forwardedStates = ['native_summary', 'title_only', 'unavailable'] as const;
export const forwardedEntryKinds = ['preview', 'forwarded', 'attachment_hint', 'unavailable'] as const;
export const forwardedAttachmentHints = ['image', 'sticker', 'unknown'] as const;
export const forwardedReasons = ['native_nested_unavailable', 'native_nested_depth_limit'] as const;
export const forwardedLimits = ['native_summary_truncated', 'summary_character_limit', 'preview_line_limit',
  'preview_entry_limit', 'retained_summary_may_be_partial'] as const;

const heading = /^\[Chat History\](?: (.*))?$/u;
const attachmentHints = new Map<string, typeof forwardedAttachmentHints[number]>([
  ['[Photo]', 'image'], ['[Sticker]', 'sticker'], ['[media]', 'unknown'],
]);
const unavailableMarkers = new Map<string, typeof forwardedReasons[number]>([
  ['[Nested chat history unavailable]', 'native_nested_unavailable'],
  ['[Nested chat history omitted: depth limit]', 'native_nested_depth_limit'],
]);

interface ForwardedEntry {
  position: number;
  parentPosition: number | null;
  text: string;
  kind: typeof forwardedEntryKinds[number];
  senderLabel?: string;
  title?: string;
  reason?: typeof forwardedReasons[number];
  attachment?: { kindHint: typeof forwardedAttachmentHints[number]; availability: 'unavailable'; reason: 'native_summary_no_asset_id' };
}

type PreviewEntry = Omit<ForwardedEntry, 'position' | 'parentPosition'> & { entries?: PreviewEntry[] };

export function parseForwardedSummary(value: unknown, { preview = false, retained = false } = {}) {
  const limits = new Set<typeof forwardedLimits[number]>();
  const maxLength = preview ? 32_768 : 65_536;
  const source = typeof value === 'string' ? value : '';
  if (source.length > maxLength) limits.add('summary_character_limit');
  if (retained && source.length >= storedMessageBodyLimit) limits.add('retained_summary_may_be_partial');
  const lines = source.slice(0, maxLength).replace(/[\u0000\u202a-\u202e\u2066-\u2069]/gu, '').split('\n');
  if (lines.at(-1)?.trimEnd() === '[Chat History truncated]') {
    limits.add('native_summary_truncated');
    lines.pop();
  }
  const result = (state: typeof forwardedStates[number], items: ForwardedEntry[], title?: string) => ({
    state, ...(title ? { title } : {}), items, embeddedMediaAvailable: false as const, truncated: limits.size > 0, limits: [...limits],
  });
  const first = lines[0]?.trimEnd();
  if (!first || first === '[Chat History unavailable]') return result('unavailable', []);
  const parsedHeading = heading.exec(first);
  if (!parsedHeading) return result('title_only', [], lines.join('\n'));

  const items: ForwardedEntry[] = [];
  const ancestors: ForwardedEntry[] = [];
  for (const line of lines.slice(1)) {
    const readable = line.trim();
    if (!readable) continue;
    if (preview && items.length === 100) {
      limits.add('preview_line_limit');
      break;
    }
    // Indentation is meaningful only below an apparent nested history. Native
    // summaries preserve line breaks from titles and bodies without escaping them.
    const indent = /^ */.exec(line)![0].length;
    const candidate = indent >= 2 && indent <= 10 && indent % 2 === 0 ? ancestors[indent / 2 - 1] : undefined;
    const parent = candidate?.kind === 'forwarded' ? candidate : undefined;
    const reason = parent ? unavailableMarkers.get(readable) : undefined;
    const author = reason ? undefined : /^([^:\n]{1,120}): (.+)$/u.exec(readable);
    const body = author?.[2] ?? readable;
    const nested = reason ? undefined : heading.exec(body);
    const kindHint = attachmentHints.get(body);
    if (preview && body.length > 2048) limits.add('preview_entry_limit');
    const entry: ForwardedEntry = { position: items.length + 1, parentPosition: parent?.position ?? null,
      text: preview ? body.slice(0, 2048) : body,
      kind: reason ? 'unavailable' : nested ? 'forwarded' : kindHint ? 'attachment_hint' : 'preview',
      ...(author?.[1] ? { senderLabel: author[1] } : {}),
      ...(nested?.[1] ? { title: preview ? nested[1].slice(0, 2048) : nested[1] } : {}),
      ...(reason ? { reason } : {}),
      ...(kindHint ? { attachment: { kindHint, availability: 'unavailable', reason: 'native_summary_no_asset_id' } } : {}),
    };
    items.push(entry);
    ancestors.length = parent ? indent / 2 : 0;
    ancestors.push(entry);
  }
  return result(items.length ? 'native_summary' : 'title_only', items, parsedHeading[1]);
}

export function forwardedPreview(body: unknown, retained = false) {
  const { items, ...summary } = parseForwardedSummary(body, { preview: true, retained });
  const entries: PreviewEntry[] = [];
  const byPosition: PreviewEntry[] = [];
  for (const { position, parentPosition, ...entry } of items) {
    const item: PreviewEntry = entry;
    const parent = parentPosition === null ? undefined : byPosition[parentPosition - 1];
    if (parent) (parent.entries ??= []).push(item);
    else entries.push(item);
    byPosition[position - 1] = item;
  }
  return { ...summary, entries };
}
