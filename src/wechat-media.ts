import { createHash } from 'node:crypto';
import { validNativeId } from './wechat-account.js';
import { record } from './wechat-api.js';
import type { DraftAttachment } from './wechat-vault.js';

const png = Buffer.from([137, 80, 78, 71, 13, 10, 26, 10]);
const maximumUpload = 128 * 1024;
const maximumInlineDocumentUpload = 1024 * 1024;
export const maxBrowserMediaBytes = 32 * 1024 * 1024;
export const maxAttachmentEncoding = 4 * Math.ceil(maximumInlineDocumentUpload / 3);
export const maxWechatRequestBytes = maxAttachmentEncoding + 32 * 1024;
export const browserAttachmentLimits = { image: 25 * 1024 * 1024 - 17, file: 32 * 1024 * 1024, office: 8 * 1024 * 1024 };
export const maxBrowserAttachmentRequestBytes = browserAttachmentLimits.file + 16 * 1024;
export const officeMimeTypes = {
  doc: 'application/msword',
  xls: 'application/vnd.ms-excel',
  docx: 'application/vnd.openxmlformats-officedocument.wordprocessingml.document',
  xlsx: 'application/vnd.openxmlformats-officedocument.spreadsheetml.sheet',
} as const;
export const attachmentMimes = ['image/png', 'image/jpeg', 'text/plain', 'application/pdf', officeMimeTypes.docx, officeMimeTypes.xlsx] as const;
export const stickerPreviewMimes = ['image/gif', 'image/webp', 'image/apng'] as const;

export function supportsStickerFrames(mime: string | undefined) {
  return mime === 'image/gif' || mime === 'image/webp' || mime === 'image/apng';
}
const attachmentFormats = {
  'image/png': { suffix: /\.png$/i, kind: 'image', limit: maximumUpload },
  'image/jpeg': { suffix: /\.jpe?g$/i, kind: 'image', limit: maximumUpload },
  'text/plain': { suffix: /\.txt$/i, kind: 'file', limit: maximumUpload },
  'application/pdf': { suffix: /\.pdf$/i, kind: 'file', limit: maximumInlineDocumentUpload },
  [officeMimeTypes.docx]: { suffix: /\.docx$/i, kind: 'file', limit: maximumInlineDocumentUpload },
  [officeMimeTypes.xlsx]: { suffix: /\.xlsx$/i, kind: 'file', limit: maximumInlineDocumentUpload },
} as const;
const filename = /^(?!.*[\u202a-\u202e\u2066-\u2069])[^\s./\\:][^/\\:\u0000-\u001f\u007f]{0,99}$/u;
const compoundFileMagic = Buffer.from('d0cf11e0a1b11ae1', 'hex');

const dimensions = (width: number, height: number) => width > 0 && height > 0
  && width <= 8192 && height <= 8192 && width * height <= 20_000_000;

function jpegDimensions(bytes: Buffer) {
  if (bytes.length < 12 || bytes[0] !== 0xff || bytes[1] !== 0xd8) return false;
  for (let index = 2; index + 4 < bytes.length;) {
    if (bytes[index++] !== 0xff) return false;
    while (bytes[index] === 0xff) index++;
    const marker = bytes[index++];
    if (marker === undefined || marker === 0xda || marker === 0xd9 || index + 1 >= bytes.length) return false;
    const length = bytes.readUInt16BE(index);
    if (length < 2 || index + length > bytes.length) return false;
    if ([0xc0, 0xc1, 0xc2, 0xc3, 0xc5, 0xc6, 0xc7, 0xc9, 0xca, 0xcb, 0xcd, 0xce, 0xcf].includes(marker)) {
      if (length < 8) return false;
      const width = bytes.readUInt16BE(index + 5);
      const height = bytes.readUInt16BE(index + 3);
      return dimensions(width, height) && { width, height };
    }
    index += length;
  }
  return false;
}

export function imageDimensions(bytes: Buffer, mime: string) {
  if (mime === 'image/jpeg') return jpegDimensions(bytes) || undefined;
  let width: number;
  let height: number;
  if ((mime === 'image/png' || mime === 'image/apng') && bytes.length >= 24 && bytes.subarray(0, 8).equals(png)
    && bytes.toString('ascii', 12, 16) === 'IHDR') {
    width = bytes.readUInt32BE(16);
    height = bytes.readUInt32BE(20);
  } else if (mime === 'image/gif' && bytes.length >= 13 && /^GIF8[79]a/.test(bytes.toString('ascii', 0, 6))) {
    width = bytes.readUInt16LE(6);
    height = bytes.readUInt16LE(8);
  } else if (mime === 'image/webp' && bytes.length >= 25 && /^RIFF....WEBP/s.test(bytes.toString('ascii', 0, 12))) {
    const chunk = bytes.toString('ascii', 12, 16);
    if (chunk === 'VP8X' && bytes.length >= 30) {
      width = bytes.readUIntLE(24, 3) + 1;
      height = bytes.readUIntLE(27, 3) + 1;
    } else if (chunk === 'VP8L' && bytes[20] === 0x2f) {
      const size = bytes.readUInt32LE(21);
      width = (size & 0x3fff) + 1;
      height = ((size >>> 14) & 0x3fff) + 1;
    } else if (chunk === 'VP8 ' && bytes.length >= 30 && bytes.readUIntLE(23, 3) === 0x2a019d) {
      width = bytes.readUInt16LE(26) & 0x3fff;
      height = bytes.readUInt16LE(28) & 0x3fff;
    } else return;
  } else return;
  if (dimensions(width, height)) return { width, height };
}

export function staticChatImage(bytes: Buffer, mime: 'image/png' | 'image/jpeg') {
  if (mime === 'image/jpeg') return bytes.length >= 2 && bytes.readUInt16BE(bytes.length - 2) === 0xffd9;
  for (let offset = png.length; offset + 12 <= bytes.length;) {
    const length = bytes.readUInt32BE(offset);
    const chunk = bytes.toString('ascii', offset + 4, offset + 8);
    offset += 12 + length;
    if (offset > bytes.length || chunk === 'acTL' || chunk === 'fcTL' || chunk === 'fdAT') return false;
    if (chunk === 'IEND') return length === 0 && offset === bytes.length;
  }
  return false;
}

function hasPngAnimation(bytes: Buffer) {
  for (let offset = png.length; offset + 12 <= bytes.length;) {
    const length = bytes.readUInt32BE(offset);
    const chunk = bytes.toString('ascii', offset + 4, offset + 8);
    offset += 12 + length;
    if (offset > bytes.length || chunk === 'IDAT' || chunk === 'IEND') return false;
    if (chunk === 'acTL') return true;
  }
  return false;
}

function textFile(bytes: Buffer) {
  try {
    const value = new TextDecoder('utf-8', { fatal: true }).decode(bytes);
    return value.length > 0 && !/[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]/.test(value);
  } catch { return false; }
}

function flacAudio(bytes: Buffer) {
  if (bytes.length < 44 || bytes.toString('latin1', 0, 4) !== 'fLaC') return false;
  let offset = 4;
  for (let index = 0; index < 64 && offset + 4 <= bytes.length; index++) {
    const header = bytes[offset]!;
    const block = header & 0x7f;
    const size = bytes.readUIntBE(offset + 1, 3);
    if (block === 127 || (index === 0 ? block !== 0 || size !== 34 : block === 0)) return false;
    offset += 4 + size;
    if (offset > bytes.length) return false;
    if (header & 0x80) {
      return offset + 2 <= bytes.length && bytes[offset] === 0xff && (bytes[offset + 1]! & 0xfe) === 0xf8;
    }
  }
  return false;
}

interface Mp4Box { type: string; data: number; end: number; }

function mp4Boxes(bytes: Buffer, start: number, end: number) {
  const boxes: Mp4Box[] = [];
  for (let offset = start; offset < end;) {
    if (end - offset < 8 || boxes.length >= 256) return;
    const shortSize = bytes.readUInt32BE(offset);
    const header = shortSize === 1 ? 16 : 8;
    if (end - offset < header) return;
    const size = shortSize === 0 ? end - offset : shortSize === 1 ? Number(bytes.readBigUInt64BE(offset + 8)) : shortSize;
    if (!Number.isSafeInteger(size) || size < header || size > end - offset) return;
    boxes.push({ type: bytes.toString('latin1', offset + 4, offset + 8), data: offset + header, end: offset + size });
    offset += size;
  }
  return boxes;
}

function singleMp4Box(boxes: Mp4Box[] | undefined, type: string) {
  const [first, duplicate] = boxes?.filter(box => box.type === type) ?? [];
  return duplicate ? undefined : first;
}

function audioOnlyMp4(bytes: Buffer) {
  const boxes = mp4Boxes(bytes, 0, bytes.length);
  const fileType = boxes?.[0];
  const movie = singleMp4Box(boxes, 'moov');
  if (fileType?.type !== 'ftyp' || fileType.end - fileType.data < 8 || !movie
    || !boxes?.some(box => box.type === 'mdat' && box.end > box.data)) return false;

  // The M4A brand may also carry video. Check each track's handler instead of trusting the extension.
  const tracks = mp4Boxes(bytes, movie.data, movie.end)?.filter(box => box.type === 'trak');
  return Boolean(tracks?.length && tracks.length <= 16 && tracks.every(track => {
    const media = singleMp4Box(mp4Boxes(bytes, track.data, track.end), 'mdia');
    const handler = media && singleMp4Box(mp4Boxes(bytes, media.data, media.end), 'hdlr');
    return handler && handler.end - handler.data >= 12 && bytes.toString('latin1', handler.data + 8, handler.data + 12) === 'soun';
  }));
}

function recognizedMedia(bytes: Buffer, declared: string) {
  if (imageDimensions(bytes, 'image/png')) return hasPngAnimation(bytes) ? 'image/apng' : 'image/png';
  if (jpegDimensions(bytes)) return 'image/jpeg';
  const ascii = bytes.subarray(0, 24).toString('ascii');
  if (imageDimensions(bytes, 'image/gif')) return 'image/gif';
  if (imageDimensions(bytes, 'image/webp')) return 'image/webp';
  if (/^RIFF....WAVE/s.test(ascii)) return 'audio/wav';
  if (ascii.startsWith('OggS')) return 'audio/ogg';
  if (flacAudio(bytes)) return 'audio/flac';
  if (ascii.startsWith('ID3') || declared === 'audio/mpeg' && bytes[0] === 0xff && ((bytes[1] ?? 0) & 0xe0) === 0xe0) return 'audio/mpeg';
  if (ascii.startsWith('#!SILK_V3') || ascii.startsWith('\u0002#!SILK_V3')) return 'audio/silk';
  if (bytes.length >= 16 && ascii.slice(4, 8) === 'ftyp') return 'video/mp4';
  if (ascii.startsWith('%PDF-')) return 'application/pdf';
  if (declared === 'text/plain' && textFile(bytes)) return 'text/plain';
}

export function safeCachedMedia(bytes: Buffer, type: string, asset: { kind?: string; filename?: string }) {
  const contentType = type.toLowerCase().split(';')[0]!.trim();
  const declared = contentType === 'audio/m4a' || contentType === 'audio/x-m4a' ? 'audio/mp4'
    : contentType === 'audio/x-flac' ? 'audio/flac' : contentType;
  const nativeFile = asset.kind === 'file' && asset.filename !== undefined && filename.test(asset.filename) ? asset.filename : undefined;
  if (declared === 'audio/mp4' || declared === 'application/octet-stream' && nativeFile && /\.m4a$/i.test(nativeFile)) {
    return audioOnlyMp4(bytes) ? 'audio/mp4' : undefined;
  }
  // Native WeChat serves ordinary files as octet-stream, including verified UTF-8 .txt attachments.
  const textAttachment = declared === 'application/octet-stream' && nativeFile && /\.txt$/i.test(nativeFile);
  const found = recognizedMedia(bytes, textAttachment ? 'text/plain' : declared);
  if (found && (found === declared || declared === 'application/octet-stream'
    || declared === 'image/png' && found === 'image/apng'
    || declared === 'audio/x-wav' && found === 'audio/wav'
    || declared === 'audio/x-silk' && found === 'audio/silk')) return found;
  if (!nativeFile) return;
  const extension = /\.(doc|xls|docx|xlsx)$/i.exec(nativeFile)?.[1]?.toLowerCase();
  if (extension === 'doc' || extension === 'xls') {
    const mime = officeMimeTypes[extension];
    if ((declared === mime || declared === 'application/octet-stream')
      && bytes.length >= 512 && bytes.subarray(0, 8).equals(compoundFileMagic)) return mime;
  } else if (extension === 'docx' || extension === 'xlsx') {
    const mime = officeMimeTypes[extension];
    if ((declared === mime || declared === 'application/octet-stream' || declared === 'application/zip')
      && bytes.length >= 22 && bytes.readUInt32LE(0) === 0x04034b50) return mime;
  }
}

export function safeWxgfDownload(bytes: Buffer, type: string, asset: { kind?: string; filename?: string; contentType?: string; mimeType?: string }) {
  const declared = type.toLowerCase().split(';')[0]!.trim();
  const proprietary = [asset.contentType, asset.mimeType].some(mime => mime?.toLowerCase() === 'image/x-wxgf');
  const nativeFile = asset.kind === 'file' && asset.filename && filename.test(asset.filename) && /\.wxgf$/i.test(asset.filename);
  if ((!proprietary && !nativeFile) || (declared !== 'image/x-wxgf' && declared !== 'application/octet-stream')) return;

  // Check the supported v2 envelope for an opaque download. This does not decode the payload.
  if (bytes.length < 22 || bytes.readUInt32BE(0) !== 0x77786766 || bytes.readUInt16BE(5) !== 2) return;
  const header = bytes[4]!;
  const width = bytes.readUInt16BE(7);
  const height = bytes.readUInt16BE(9);
  if (header >= 15 && header + 6 < bytes.length && width > 0 && width <= 4096 && height > 0 && height <= 4096) return 'image/x-wxgf';
}

function browserAttachmentLimit(mime: typeof attachmentMimes[number]) {
  return mime === officeMimeTypes.docx || mime === officeMimeTypes.xlsx
    ? browserAttachmentLimits.office : browserAttachmentLimits[attachmentFormats[mime].kind];
}

export function validateAttachment(file: DraftAttachment, storedBytes?: Buffer) {
  const mime = attachmentMimes.find(value => value === file.mime);
  if (!mime) return;
  const { suffix, kind, limit } = attachmentFormats[mime];
  if (file.kind !== kind || !suffix.test(file.name) || !filename.test(file.name)) return;
  if (file.stored) {
    if (!storedBytes || storedBytes.length !== file.stored.byteLength || storedBytes.length > browserAttachmentLimit(mime)
      || createHash('sha256').update(storedBytes).digest('hex') !== file.stored.sha256
      || safeCachedMedia(storedBytes, mime, { kind, filename: file.name }) !== mime) return;
    return Uint8Array.from(storedBytes);
  }
  if (file.data.length > 4 * Math.ceil(limit / 3) || !/^[A-Za-z0-9+/]+={0,2}$/.test(file.data) || file.data.length % 4 !== 0) return;
  const bytes = Buffer.from(file.data, 'base64');
  if (!bytes.length || bytes.length > limit || bytes.toString('base64') !== file.data
    || safeCachedMedia(bytes, mime, { kind, filename: file.name }) !== mime) return;
  return Uint8Array.from(bytes);
}

export function browserAttachment(name: string, bytes: Buffer): DraftAttachment | undefined {
  const mime = attachmentMimes.find(value => attachmentFormats[value].suffix.test(name));
  if (!mime || !filename.test(name)) return;
  const { kind, limit } = attachmentFormats[mime];
  if (!bytes.length || bytes.length > browserAttachmentLimit(mime)
    || safeCachedMedia(bytes, mime, { kind, filename: name }) !== mime) return;
  if (bytes.length <= limit) return { name, mime, kind, data: bytes.toString('base64') };
  // The empty inline field lets older versions reject these drafts safely during a rollback.
  return { name, mime, kind, data: '', stored: { byteLength: bytes.length, sha256: createHash('sha256').update(bytes).digest('hex') } };
}

export function assetSummary(value: unknown, accountId: string, messageId: string) {
  const item = record(value);
  if (!validNativeId(item.id) || item.accountId !== accountId || item.messageId !== messageId) return;
  const kind = typeof item.kind === 'string' && /^[a-z_]{1,32}$/.test(item.kind) ? item.kind : undefined;
  const fields: Partial<Record<'variant' | 'actualVariant' | 'state' | 'availability' | 'contentType' | 'mediaType' | 'mimeType', string>>
    = Object.fromEntries(Object.entries(item).filter(([key, v]) =>
    ['variant', 'actualVariant', 'state', 'availability', 'contentType', 'mediaType', 'mimeType'].includes(key)
      && typeof v === 'string' && /^[A-Za-z0-9_.+/-]{1,80}$/.test(v)));
  return { id: item.id, kind, ...fields,
    ...(typeof item.filename === 'string' && filename.test(item.filename) ? { filename: item.filename } : {}),
    ...(typeof item.autoDownloadAllowed === 'boolean' ? { autoDownloadAllowed: item.autoDownloadAllowed } : {}),
    ...(typeof item.byteLength === 'number' && Number.isSafeInteger(item.byteLength) && item.byteLength >= 0
      ? { byteLength: item.byteLength } : {}),
    ...(typeof item.advertisedByteLength === 'number' && Number.isSafeInteger(item.advertisedByteLength) && item.advertisedByteLength > 0
      ? { advertisedByteLength: item.advertisedByteLength } : {}),
    ...(typeof item.animationFrames === 'number' && Number.isSafeInteger(item.animationFrames) && item.animationFrames >= 1
      ? { animationFrames: item.animationFrames } : {}),
    ...(typeof item.expiresAt === 'number' && Number.isSafeInteger(item.expiresAt) && item.expiresAt >= 0 ? { sourceExpiresAt: item.expiresAt } : {}) };
}

export function cachedAssetReceipt(value: unknown, accountId: string, messageId: string) {
  const recordValue = record(value);
  const asset = assetSummary(value, accountId, messageId);
  if (!asset || recordValue.state !== 'available'
    || !asset.byteLength || typeof recordValue.sha256 !== 'string' || !/^[a-f0-9]{64}$/.test(recordValue.sha256)) return;
  return { ...asset, byteLength: asset.byteLength, sha256: recordValue.sha256 };
}

export function cachedPreviewReceipt(value: unknown, originalSha256: string) {
  const preview = record(record(value).preview);
  if (preview.sourceSha256 !== originalSha256 || typeof preview.sha256 !== 'string' || !/^[a-f0-9]{64}$/.test(preview.sha256)
    || typeof preview.byteLength !== 'number' || !Number.isSafeInteger(preview.byteLength) || preview.byteLength <= 0
    || (preview.contentType !== 'image/png' && preview.contentType !== 'image/jpeg')) return;
  return { byteLength: preview.byteLength, mimeType: preview.contentType, sha256: preview.sha256 } as const;
}

export function assetCacheStatus(value: unknown, now: number) {
  const item = record(value);
  if (item.state === 'available') return 'cached';
  if (item.state === 'expired' || typeof item.expiresAt === 'number' && item.expiresAt * 1000 <= now) return 'expired';
  if (item.state === 'pending') return 'downloadable';
  if (item.state === 'queued' || item.state === 'running' || item.state === 'downloading') return 'downloading';
  if (item.state === 'failed' || item.state === 'cancelled') return 'download_failed';
  if (item.state === 'unsupported') return 'unsupported';
  if (item.state === 'unavailable') return 'unavailable';
  return 'unknown';
}

const downloadExtensions: Record<string, readonly string[]> = {
  'image/png': ['png'], 'image/jpeg': ['jpg', 'jpeg'], 'image/gif': ['gif'], 'image/webp': ['webp'], 'image/apng': ['apng', 'png'],
  'image/x-wxgf': ['wxgf'],
  'audio/wav': ['wav'], 'audio/ogg': ['ogg', 'oga'], 'audio/mpeg': ['mp3'], 'audio/silk': ['silk'],
  'audio/mp4': ['m4a', 'mp4'], 'audio/flac': ['flac'],
  'video/mp4': ['mp4'], 'application/pdf': ['pdf'], 'text/plain': ['txt'],
  [officeMimeTypes.docx]: ['docx'], [officeMimeTypes.xlsx]: ['xlsx'],
};

export function browserMediaName(mime: string, suggested?: string) {
  const extensions = downloadExtensions[mime];
  if (!extensions) return;
  const extension = /\.([a-z0-9]+)$/i.exec(suggested ?? '')?.[1]?.toLowerCase();
  return suggested && filename.test(suggested) && Buffer.from(suggested).toString() === suggested
    && extension && extensions.includes(extension)
    ? suggested : 'wechat-attachment.' + extensions[0];
}
