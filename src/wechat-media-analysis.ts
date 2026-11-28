import { execFile } from 'node:child_process';
import { existsSync } from 'node:fs';
import { isAbsolute, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { record } from './wechat-api.js';
import { imageDimensions, officeMimeTypes, staticChatImage } from './wechat-media.js';
import type { MediaWorkScope } from './wechat-media-work.js';
import { inspectPdf, maxPdfPages, maxPdfPagesPerRead, maximumPdfBytes } from './wechat-pdf.js';

export const mediaAnalysisLimit = 8 * 1024 * 1024;
export const documentTextPageSize = 12_000;
export const documentTextOffsetLimit = 16 * 1024 * 1024;
export const officeImagePageLimit = 64;
export const officeImagesPerPage = 2;
export const speechStartLimit = 3600;
export const videoStartLimit = 3600;
export const maximumVideoBytes = 32 * 1024 * 1024;
export const videoFrameLimit = 320 * 1024;
export const videoFramesPerSegment = 2;
export const stickerFrameLimit = 192 * 1024;
export const stickerFramesPerRead = 4;
export const stickerAnimationFormats = ['gif', 'webp', 'apng'] as const;
const speechSegmentSeconds = 45;
const videoSegmentSeconds = 45;
export const pdfPageImageLimit = 768 * 1024;
const pdfPageImageEdge = 1600;
export const officeImagePreviewLimit = 512 * 1024;
const officeImagePreviewEdge = 1600;
const helper = fileURLToPath(new URL('../ops/wechat-media-analysis.py', import.meta.url));
const legacyOfficeModules = fileURLToPath(new URL('../runtime/legacy-office/', import.meta.url));
const whisper = process.env.MCP_WHISPER_CLI ?? fileURLToPath(new URL('../runtime/whisper/whisper-cli', import.meta.url));
const whisperModel = process.env.MCP_WHISPER_MODEL ?? fileURLToPath(new URL('../runtime/whisper/ggml-tiny-q5_1.bin', import.meta.url));
const senseVoiceDir = fileURLToPath(new URL('../runtime/sensevoice/', import.meta.url));
const senseVoice = { binary: join(senseVoiceDir, 'bin', 'sherpa-onnx-offline'), model: join(senseVoiceDir, 'model.int8.onnx'),
  tokens: join(senseVoiceDir, 'tokens.txt') };
export const speechLanguages = ['auto', 'zh'] as const;
export type SpeechLanguage = typeof speechLanguages[number];
const audioFormats = { 'audio/wav': 'wav', 'audio/ogg': 'ogg', 'audio/mpeg': 'mp3', 'audio/flac': 'flac', 'audio/mp4': 'mov' } as const;
export const audioContentMimes = Object.keys(audioFormats) as Array<keyof typeof audioFormats>;
const speechFormats = new Map([...Object.entries(audioFormats), ['video/mp4', 'mov']]);
const analysisStatuses = ['ready', 'no_text', 'unavailable', 'timed_out', 'unsafe_or_invalid', 'busy', 'unsupported'] as const;
type AnalysisState = typeof analysisStatuses[number];
type Operation = 'ocr' | 'pdf' | keyof typeof officeMimeTypes | 'video' | 'speech' | 'sticker';
type VideoFrame = { atSeconds: number; bytes: Buffer };
type SpeechSegment = { startSeconds: number; durationSeconds: number; nextStartSeconds: number | null };
type VideoSegment = { startSeconds: number; endSeconds: number; nextStartSeconds: number | null };
type SubtitleCue = { startSeconds: number; endSeconds: number; text: string };
interface TextAnalysis {
  state: AnalysisState | 'no_audio' | 'batch_limit' | 'out_of_range' | 'uncertain';
  method?: string;
  text?: string;
  truncated?: boolean;
  segment?: SpeechSegment;
  review?: { reason: 'short_repeated_fragment'; original: { method: 'sensevoice'; text: string };
    secondPass: 'different' | 'same' | 'no_text' | 'unavailable'; alternative?: { method: 'whisper'; text: string } };
}
export interface DocumentTextSlice {
  startOffset: number;
  endOffset: number;
  nextOffset: number | null;
  sourceTextLimited?: true;
}
export type OfficeImageRequest = { page: number; mode: 'image' | 'ocr' | 'both' };
const officeImageStates = [...analysisStatuses, 'over_limit'] as const;
type OfficeImageLocation = { paragraph: number } | { sheet: string; cell?: string };
type OfficeImageResult = OfficeImageLocation & {
  index: number;
  state: typeof officeImageStates[number];
  reason?: 'cropped' | 'embedded_image_missing' | 'image_format';
  width?: number;
  height?: number;
  text?: string;
  truncated?: boolean;
  ocr?: { state: AnalysisState; text?: string; truncated?: boolean };
  bytes?: Buffer;
};
export interface OfficeImagePage {
  page: number;
  state: 'ready' | 'none' | 'out_of_range' | 'unsafe_or_invalid' | 'batch_limit';
  nextPage: number | null;
  sourceLimited?: true;
  items: OfficeImageResult[];
}
interface MediaAnalysis extends TextAnalysis {
  documentPage?: DocumentTextSlice;
  officeImages?: OfficeImagePage;
  pageLimit?: number;
  pdfOcr?: { pages: { page: number; state: AnalysisState }[]; unattempted: number };
  pageRenderState?: AnalysisState;
  pageImage?: Buffer;
  pdfPages?: Omit<MediaAnalysis, 'pdfPages'>[];
  width?: number;
  height?: number;
  durationSeconds?: number;
  videoSegment?: VideoSegment;
  hasAudio?: boolean;
  audioTranscript?: TextAnalysis;
  subtitles?: { state: string; text?: string; truncated?: boolean; cues?: SubtitleCue[] };
  frameOcr?: { atSeconds: number; state: AnalysisState; text?: string; truncated?: boolean }[];
  frames?: VideoFrame[];
  stickerAnimation?: {
    format: typeof stickerAnimationFormats[number]; frameCount: number; durationMilliseconds: number;
    frames: { frameNumber: number; atMilliseconds: number; durationMilliseconds: number; bytes?: Buffer; ocr?: TextAnalysis }[];
  };
}
interface AnalysisOptions {
  work?: MediaWorkScope;
  officePackageCheck?: boolean;
  officeImages?: OfficeImageRequest;
  documentOffset?: number;
  videoText?: boolean | 'captions';
  videoStartSeconds?: number;
  stickerMode?: 'image' | 'text' | 'both';
  audioMime?: string;
  speechLanguage?: SpeechLanguage;
  whisperReview?: true;
  speechStartSeconds?: number;
  speechBudget?: { remainingTranscripts: number };
  pdfPage?: { number: number; mode: 'text' | 'image' | 'both'; count?: number };
}

let active = 0;
let transcribing = false;

export function shortRepeatedSpeechFragment(result: Pick<TextAnalysis, 'method' | 'text'>) {
  if (result.method !== 'sensevoice') return;
  const compact = result.text?.normalize('NFKC').replace(/[\s.,!?，。！？]+/gu, '');
  if (compact && /^([a-z])\1{1,3}$/i.test(compact)) return compact;
}

function speechEngine(language: SpeechLanguage, whisperReview = false) {
  if (process.platform !== 'linux') return;
  if (!whisperReview && language === 'zh' && Object.values(senseVoice).every(path => existsSync(path))) return senseVoice;
  if ([whisper, whisperModel].every(path => isAbsolute(path) && existsSync(path))) {
    return { binary: whisper, model: whisperModel, tokens: undefined };
  }
}

export function speechAvailable(language: SpeechLanguage = 'auto') {
  return Boolean(speechEngine(language));
}

export function supportsAudioContent(mime: string): mime is keyof typeof audioFormats {
  return Object.hasOwn(audioFormats, mime);
}

export function officeOperation(mime: string) {
  return (Object.keys(officeMimeTypes) as (keyof typeof officeMimeTypes)[]).find(operation => officeMimeTypes[operation] === mime);
}

function textPage(startOffset: number, endOffset: number, more: boolean): DocumentTextSlice {
  const limited = more && endOffset >= documentTextOffsetLimit;
  return { startOffset, endOffset, nextOffset: more && !limited ? endOffset : null, ...(limited ? { sourceTextLimited: true } : {}) };
}

export function analyzePlainText(bytes: Buffer, offset: number): MediaAnalysis {
  if (!Number.isSafeInteger(offset) || offset < 0 || offset >= documentTextOffsetLimit || bytes.length > mediaAnalysisLimit) {
    return { state: 'unsafe_or_invalid' };
  }
  const value = bytes.toString('utf8').replace(/[\u0000-\u0008\u000b\u000c\u000e-\u001f\u007f\u202a-\u202e\u2066-\u2069]/g, '');
  const limit = Math.min(offset + documentTextPageSize, documentTextOffsetLimit);
  let position = 0;
  let start = 0;
  let end = 0;
  for (const character of value) {
    if (position === offset) start = end;
    if (position === limit) break;
    position++;
    end += character.length;
  }
  if (position < offset) return { state: 'out_of_range' };
  const text = position > offset ? value.slice(start, end) : '';
  const truncated = end < value.length;
  return { state: text.trim() ? 'ready' : 'no_text', method: 'txt', text, truncated,
    documentPage: textPage(offset, position, truncated) };
}

function checkedOfficeImage(value: unknown, index: number, operation: 'docx' | 'xlsx', mode: OfficeImageRequest['mode']): OfficeImageResult | undefined {
  const { index: observedIndex, paragraph, sheet, cell, state, reason, text, truncated, base64, ocr } = record(value);
  const status = officeImageStates.find(candidate => candidate === state);
  if (observedIndex !== index || !status) return;
  let location: OfficeImageLocation;
  if (operation === 'docx') {
    if (typeof paragraph !== 'number' || !Number.isSafeInteger(paragraph) || paragraph < 1) return;
    location = { paragraph };
  } else {
    if (typeof sheet !== 'string' || Array.from(sheet).length > 120
      || cell !== undefined && (typeof cell !== 'string' || !/^[A-Z]{1,3}[1-9]\d{0,6}$/.test(cell))) return;
    location = { sheet, ...(cell === undefined ? {} : { cell }) };
  }
  const result: OfficeImageResult = { ...location, index, state: status };
  if (reason === 'cropped' || reason === 'embedded_image_missing' || reason === 'image_format') result.reason = reason;
  if (mode === 'ocr' && (status === 'ready' || status === 'no_text')) {
    if (typeof text !== 'string' || Array.from(text).length > 4000 || typeof truncated !== 'boolean') return;
    return { ...result, text, truncated };
  }
  if (mode === 'ocr' || status !== 'ready') return result;
  if (typeof base64 === 'string' && base64.length <= 4 * Math.ceil(officeImagePreviewLimit / 3)) {
    const bytes = Buffer.from(base64, 'base64');
    const size = imageDimensions(bytes, 'image/jpeg');
    if (size && size.width <= officeImagePreviewEdge && size.height <= officeImagePreviewEdge
      && bytes.length <= officeImagePreviewLimit && staticChatImage(bytes, 'image/jpeg') && bytes.toString('base64') === base64) {
      if (mode === 'both') {
        const extracted = record(ocr);
        const outcome = analysisStatuses.find(candidate => candidate === extracted.state);
        const hasText = outcome === 'ready' || outcome === 'no_text';
        result.ocr = hasText && typeof extracted.text === 'string' && Array.from(extracted.text).length <= 4000
          && typeof extracted.truncated === 'boolean' ? { state: outcome, text: extracted.text, truncated: extracted.truncated }
          : { state: !outcome || hasText ? 'unsafe_or_invalid' : outcome };
      }
      return { ...result, ...size, bytes };
    }
  }
  return { ...result, state: 'unsafe_or_invalid' };
}

function checkedOfficeImagePage(value: unknown, operation: 'docx' | 'xlsx', { page, mode }: OfficeImageRequest): OfficeImagePage {
  const invalid = { page, state: 'unsafe_or_invalid', nextPage: null, items: [] } satisfies OfficeImagePage;
  const data = record(value);
  const { state, nextPage, sourceLimited } = data;
  const expectedEmptyState = page === 1 ? 'none' : 'out_of_range';
  if (data.page !== page || !Array.isArray(data.items) || data.items.length > officeImagesPerPage
    || (state !== 'ready' && state !== expectedEmptyState)) return invalid;
  if (state !== 'ready') return data.items.length || nextPage !== null || sourceLimited !== undefined
    ? invalid : { page, state: expectedEmptyState, nextPage: null, items: [] };
  if (!data.items.length || nextPage !== null && (nextPage !== page + 1 || nextPage > officeImagePageLimit
    || data.items.length !== officeImagesPerPage)
    || sourceLimited !== undefined && (sourceLimited !== true || page !== officeImagePageLimit
      || data.items.length !== officeImagesPerPage || nextPage !== null)) return invalid;
  const start = (page - 1) * officeImagesPerPage + 1;
  const items: OfficeImageResult[] = [];
  for (const [offset, item] of data.items.entries()) {
    const parsed = checkedOfficeImage(item, start + offset, operation, mode);
    if (!parsed) return invalid;
    items.push(parsed);
  }
  return { page, state, nextPage: nextPage as number | null, ...(sourceLimited ? { sourceLimited: true } : {}), items };
}

function checkedStickerAnimation(data: Record<string, unknown>, mode: AnalysisOptions['stickerMode']): MediaAnalysis {
  const invalid: MediaAnalysis = { state: 'unsafe_or_invalid' };
  const { frameCount, durationMilliseconds, frames } = data;
  const format = stickerAnimationFormats.find(candidate => candidate === data.format);
  const still = format === 'webp' && frameCount === 1 && durationMilliseconds === 0;
  if (!format || typeof frameCount !== 'number' || !Number.isSafeInteger(frameCount) || frameCount <= 0 || frameCount > 300
    || typeof durationMilliseconds !== 'number' || !Number.isSafeInteger(durationMilliseconds) || (!still && durationMilliseconds <= 0)
    || durationMilliseconds > 120_000 || !Array.isArray(frames) || frames.length !== Math.min(frameCount, stickerFramesPerRead)) return invalid;
  const checked: NonNullable<MediaAnalysis['stickerAnimation']>['frames'] = [];
  for (const value of frames) {
    const { frameNumber, atMilliseconds, durationMilliseconds: length, base64, ocr } = record(value);
    const previous = checked.at(-1);
    if (typeof frameNumber !== 'number' || !Number.isSafeInteger(frameNumber) || frameNumber <= (previous?.frameNumber ?? 0) || frameNumber > frameCount
      || typeof atMilliseconds !== 'number' || !Number.isSafeInteger(atMilliseconds) || atMilliseconds < 0
      || typeof length !== 'number' || !Number.isSafeInteger(length) || length < (still ? 0 : 1) || atMilliseconds + length > durationMilliseconds
      || previous && atMilliseconds < previous.atMilliseconds + previous.durationMilliseconds) return invalid;
    let bytes: Buffer | undefined;
    if (mode !== 'text') {
      if (typeof base64 !== 'string' || base64.length > 4 * Math.ceil(stickerFrameLimit / 3)) return invalid;
      bytes = Buffer.from(base64, 'base64');
      const size = imageDimensions(bytes, 'image/jpeg');
      if (!size || size.width > 640 || size.height > 640 || bytes.length > stickerFrameLimit) return invalid;
    }
    const observed = record(ocr);
    const state = analysisStatuses.find(status => status === observed.state);
    checked.push({ frameNumber, atMilliseconds, durationMilliseconds: length, bytes,
      ...(state ? { ocr: { state, method: 'ocr', ...(typeof observed.text === 'string' ? { text: observed.text.slice(0, 4000) } : {}),
        truncated: observed.truncated === true } } : {}) });
  }
  if (checked[0]?.atMilliseconds !== 0 || checked[0].frameNumber !== 1 || checked.at(-1)?.frameNumber !== frameCount) return invalid;
  return { state: 'ready', method: format + '_frame_sampling',
    stickerAnimation: { format, frameCount, durationMilliseconds, frames: checked } };
}

function checkedAnalysis(value: unknown, operation: Operation, options: AnalysisOptions): MediaAnalysis {
  const data = record(value);
  const documentOffset = options.documentOffset;
  if (documentOffset !== undefined && data.state === 'out_of_range') return { state: 'out_of_range' };
  if (operation === 'speech' && data.state === 'out_of_range') {
    const requested = options.speechStartSeconds ?? 0;
    const { startSeconds, durationSeconds, nextStartSeconds } = record(data.segment);
    if (requested > 0 && startSeconds === requested && durationSeconds === 0 && nextStartSeconds === null) {
      return { state: 'out_of_range', segment: { startSeconds, durationSeconds, nextStartSeconds } };
    }
    return { state: 'unsafe_or_invalid' };
  }
  const state = analysisStatuses.find(item => item === data.state) ?? 'unsafe_or_invalid';
  const result: MediaAnalysis = { state };
  if (operation === 'sticker') return state === 'ready' ? checkedStickerAnimation(data, options.stickerMode) : result;
  const pdfPage = operation === 'pdf' ? options.pdfPage : undefined;
  if (pdfPage?.count !== undefined) {
    if (state !== 'ready') return result;
    if (!Array.isArray(data.pages) || data.pages.length !== pdfPage.count) return { state: 'unsafe_or_invalid' };
    result.pdfPages = data.pages.map((page, index) => checkedAnalysis(page, 'pdf', {
      pdfPage: { number: pdfPage.number + index, mode: pdfPage.mode },
    }));
    return result;
  }
  if (pdfPage && pdfPage.mode !== 'text') {
    const observed = analysisStatuses.find(item => item === data.pageRenderState) ?? state;
    result.pageRenderState = observed;
    if (observed === 'ready') {
      const blob = data.pageImage;
      if (typeof blob === 'string' && blob.length <= 4 * Math.ceil(pdfPageImageLimit / 3)) {
        const bytes = Buffer.from(blob, 'base64');
        const size = imageDimensions(bytes, 'image/jpeg');
        if (size && size.width <= pdfPageImageEdge && size.height <= pdfPageImageEdge && bytes.length <= pdfPageImageLimit) {
          result.pageImage = bytes;
        }
      }
      if (!result.pageImage) {
        result.pageRenderState = 'unsafe_or_invalid';
        if (pdfPage.mode === 'image') result.state = 'unsafe_or_invalid';
      }
    }
  }
  if (result.state !== 'ready' && result.state !== 'no_text') return result;
  if (options.officeImages && (operation === 'docx' || operation === 'xlsx')) {
    result.officeImages = checkedOfficeImagePage(data.officeImages, operation, options.officeImages);
  }
  result.method = operation === 'speech' ? (data.method === 'sensevoice' ? 'sensevoice' : 'whisper') : operation;
  if (documentOffset !== undefined) {
    const { text, truncated } = data;
    const supplied = record(data.documentPage);
    if (typeof text !== 'string' || text.length > documentTextPageSize * 2 || typeof truncated !== 'boolean') {
      return { state: 'unsafe_or_invalid' };
    }
    const length = Array.from(text).length;
    const end = documentOffset + length;
    const observed = textPage(documentOffset, end, truncated);
    if (length > documentTextPageSize || end > documentTextOffsetLimit || truncated && end !== Math.min(documentOffset + documentTextPageSize, documentTextOffsetLimit)
      || supplied.startOffset !== documentOffset || supplied.endOffset !== end || supplied.nextOffset !== observed.nextOffset
      || supplied.sourceTextLimited !== observed.sourceTextLimited) return { state: 'unsafe_or_invalid' };
    return { ...result, text, truncated, documentPage: observed };
  }
  if (typeof data.text === 'string') result.text = data.text.slice(0, documentTextPageSize);
  if (typeof data.truncated === 'boolean') result.truncated = data.truncated;
  if (operation === 'speech') {
    const speechStartSeconds = options.speechStartSeconds ?? 0;
    const { startSeconds, durationSeconds, nextStartSeconds } = record(data.segment);
    if (startSeconds !== speechStartSeconds || typeof durationSeconds !== 'number'
      || !Number.isFinite(durationSeconds) || durationSeconds < 0 || durationSeconds > speechSegmentSeconds
      || (nextStartSeconds !== null && (nextStartSeconds !== speechStartSeconds + speechSegmentSeconds
        || nextStartSeconds > speechStartLimit || durationSeconds !== speechSegmentSeconds))) {
      return { state: 'unsafe_or_invalid' };
    }
    result.segment = { startSeconds, durationSeconds, nextStartSeconds };
  }
  if (pdfPage) {
    if (data.method === 'pdf_ocr' || data.method === 'pdf_page') result.method = data.method;
  } else if (operation === 'pdf' && data.pageLimit === 30) {
    result.pageLimit = 30;
    const { pages, unattempted } = record(data.pdfOcr);
    if (Array.isArray(pages) && typeof unattempted === 'number' && Number.isInteger(unattempted) && unattempted >= 0 && unattempted <= 30) {
      result.pdfOcr = { pages: pages.slice(0, 2).flatMap(value => {
        const { page, state: observed } = record(value);
        const status = analysisStatuses.find(item => item === observed);
        return typeof page === 'number' && Number.isInteger(page) && page >= 1 && page <= 30 && status ? [{ page, state: status }] : [];
      }), unattempted };
      if (result.pdfOcr.pages.some(page => page.state === 'ready')) result.method = 'pdf_ocr';
    }
  }
  const duration = data.durationSeconds;
  if (operation === 'video' && typeof duration === 'number' && duration > 0 && duration <= videoStartLimit) {
    const start = options.videoStartSeconds;
    if (start !== undefined) {
      if (start >= duration) return { state: 'out_of_range', durationSeconds: duration };
      const nextStart = start + videoSegmentSeconds;
      result.videoSegment = { startSeconds: start, endSeconds: Math.min(nextStart, duration),
        nextStartSeconds: nextStart < duration ? nextStart : null };
    }
    result.durationSeconds = duration;
    if (typeof data.hasAudio === 'boolean') result.hasAudio = data.hasAudio;
    if (typeof data.width === 'number' && Number.isSafeInteger(data.width) && data.width > 0 && data.width <= 8192) result.width = data.width;
    if (typeof data.height === 'number' && Number.isSafeInteger(data.height) && data.height > 0 && data.height <= 8192) result.height = data.height;
    const subtitles = record(data.subtitles);
    if (typeof subtitles.state === 'string') result.subtitles = { state: subtitles.state,
      ...(typeof subtitles.text === 'string' ? { text: subtitles.text.slice(0, 12_000) } : {}), truncated: subtitles.truncated === true };
    const segment = result.videoSegment;
    if (segment && result.subtitles && Array.isArray(subtitles.cues)) {
      result.subtitles.cues = subtitles.cues.slice(0, 64).flatMap(value => {
        const { startSeconds, endSeconds, text } = record(value);
        return typeof startSeconds === 'number' && startSeconds >= segment.startSeconds
          && typeof endSeconds === 'number' && startSeconds < endSeconds && endSeconds <= segment.endSeconds
          && typeof text === 'string' && text.length <= 12_000 ? [{ startSeconds, endSeconds, text }] : [];
      });
    }
    if (Array.isArray(data.frames)) result.frames = data.frames.slice(0, videoFramesPerSegment).flatMap(value => {
      const frame = record(value);
      if (typeof frame.atSeconds !== 'number' || frame.atSeconds < 0 || frame.atSeconds > duration
        || segment && (frame.atSeconds < segment.startSeconds || frame.atSeconds >= segment.endSeconds)
        || typeof frame.base64 !== 'string' || frame.base64.length > 4 * Math.ceil(videoFrameLimit / 3)) return [];
      const bytes = Buffer.from(frame.base64, 'base64');
      return bytes.length <= videoFrameLimit && imageDimensions(bytes, 'image/jpeg') ? [{ atSeconds: frame.atSeconds, bytes }] : [];
    });
    if (Array.isArray(data.frameOcr)) result.frameOcr = data.frameOcr.slice(0, 2).flatMap(value => {
      const { atSeconds, state: observed, text, truncated } = record(value);
      const status = analysisStatuses.find(item => item === observed);
      if (typeof atSeconds !== 'number' || !result.frames?.some(frame => frame.atSeconds === atSeconds) || !status) return [];
      return [{ atSeconds, state: status, ...(typeof text === 'string' ? { text: text.slice(0, 4_000) } : {}),
        ...(typeof truncated === 'boolean' ? { truncated } : {}) }];
    });
  }
  return result;
}

export async function analyzeMedia(operation: Operation, bytes: Buffer, signal?: AbortSignal,
  options: AnalysisOptions = {}): Promise<MediaAnalysis> {
  if (process.platform !== 'linux') return { state: 'unavailable' };
  const pdfPage = operation === 'pdf' ? options.pdfPage : undefined;
  const speech = operation === 'speech';
  const videoWindow = options.videoStartSeconds !== undefined && (operation === 'video' || speech && options.audioMime === 'video/mp4');
  if (bytes.length > (pdfPage ? maximumPdfBytes : videoWindow ? maximumVideoBytes : mediaAnalysisLimit)) return { state: 'unsafe_or_invalid' };
  const demuxer = options.audioMime && speechFormats.get(options.audioMime);
  const speechLanguage = options.speechLanguage ?? 'auto';
  const engine = speech ? speechEngine(speechLanguage, options.whisperReview) : undefined;
  if (speech && (!demuxer || !engine)) return { state: 'unavailable' };
  const speechStartSeconds = options.speechStartSeconds ?? 0;
  const videoStartSeconds = operation === 'video' ? options.videoStartSeconds : undefined;
  const documentOffset = options.documentOffset;
  const officeImages = options.officeImages;
  if (documentOffset !== undefined && (options.officePackageCheck || !Object.hasOwn(officeMimeTypes, operation)
    || !Number.isSafeInteger(documentOffset) || documentOffset < 0 || documentOffset >= documentTextOffsetLimit)) {
    return { state: 'unsafe_or_invalid' };
  }
  if (officeImages && (options.officePackageCheck || operation !== 'docx' && operation !== 'xlsx' || !Number.isSafeInteger(officeImages.page)
    || officeImages.page < 1 || officeImages.page > officeImagePageLimit)) return { state: 'unsafe_or_invalid' };
  const pageCount = pdfPage?.count;
  if (pdfPage && (!Number.isSafeInteger(pdfPage.number) || pdfPage.number < 1 || pdfPage.number > maxPdfPages
    || pageCount !== undefined && (!Number.isSafeInteger(pageCount) || pageCount < 1 || pageCount > maxPdfPagesPerRead
      || pdfPage.number + pageCount - 1 > maxPdfPages))) return { state: 'unsafe_or_invalid' };
  if (speech && (!Number.isSafeInteger(speechStartSeconds) || speechStartSeconds < 0 || speechStartSeconds > speechStartLimit)) {
    return { state: 'unsafe_or_invalid' };
  }
  if (videoStartSeconds !== undefined && (!Number.isSafeInteger(videoStartSeconds)
    || videoStartSeconds < 0 || videoStartSeconds > videoStartLimit)) return { state: 'unsafe_or_invalid' };
  if (speech && options.speechBudget?.remainingTranscripts === 0) return { state: 'batch_limit' };
  const args = ['-I', '-S', '-B', helper, operation];
  if (operation === 'sticker') args.push(options.stickerMode ?? 'image');
  if (options.officePackageCheck && (operation === 'docx' || operation === 'xlsx')) args.push('package');
  if (operation === 'doc' || operation === 'xls') args.push(legacyOfficeModules);
  if (documentOffset !== undefined) args.push('--text-offset', String(documentOffset));
  if (officeImages) args.push('--office-images', String(officeImages.page), officeImages.mode);
  if (engine && demuxer) {
    args.push(engine.binary, engine.model, demuxer);
    if (engine.tokens) args.push(engine.tokens);
    else if (speechLanguage === 'zh') args.push('--language', speechLanguage);
    if (speechStartSeconds) args.push('--start-seconds', String(speechStartSeconds));
    if (videoWindow) args.push('--video-source');
  }
  if (operation === 'video' && options.videoText) args.push(options.videoText === 'captions' ? 'captions' : 'text');
  if (videoStartSeconds !== undefined) args.push('--start-seconds', String(videoStartSeconds));
  if (pdfPage) args.push(String(pdfPage.number), pdfPage.mode);
  if (pageCount !== undefined) args.push(String(pageCount));
  const execute = async (workSignal?: AbortSignal): Promise<MediaAnalysis> => {
    if (active >= 2 || speech && transcribing) return { state: 'busy' };
    if (speech) transcribing = true;
    active++;
    try {
      const multiplePages = pageCount !== undefined && pageCount > 1;
      return await new Promise<MediaAnalysis>((resolve) => {
        const child = execFile('/usr/bin/python3', args, {
          encoding: 'utf8', timeout: speech ? 31_000 : operation === 'video' ? 14_000 : operation === 'sticker' ? 11_000 : operation === 'pdf'
            ? (multiplePages ? 19_000 : 12_000) : officeImages ? 11_000 : 4500,
          killSignal: 'SIGKILL', maxBuffer: (multiplePages ? 3 : 2) * 1024 * 1024,
          signal: workSignal, env: { LC_ALL: 'C.UTF-8' },
        }, (error, stdout) => {
          if (error) return resolve({ state: error.code === 'ENOENT' ? 'unavailable' : error.killed ? 'timed_out' : 'unsafe_or_invalid' });
          try { resolve(checkedAnalysis(JSON.parse(stdout), operation, options)); }
          catch { resolve({ state: 'unsafe_or_invalid' }); }
        });
        child.stdin?.on('error', () => undefined);
        child.stdin?.end(bytes);
      });
    } finally {
      active--;
      if (speech) transcribing = false;
    }
  };
  const result = await (options.work ? options.work(['parse', ...args], signal, execute) : execute(signal));
  if (speech && options.speechBudget && result.state !== 'busy') options.speechBudget.remainingTranscripts--;
  const fragment = speech && result.state === 'ready' && shortRepeatedSpeechFragment(result);
  if (fragment && result.text) {
    const canReview = result.segment && result.segment.durationSeconds > 0 && result.segment.durationSeconds <= 12 && !signal?.aborted;
    const fallback = canReview ? await analyzeMedia('speech', bytes, AbortSignal.any([...(signal ? [signal] : []), AbortSignal.timeout(8000)]),
      { ...options, whisperReview: true, speechBudget: undefined }).catch(() => undefined) : undefined;
    signal?.throwIfAborted();
    const secondText = fallback?.state === 'ready' && fallback.text?.trim() ? fallback.text : undefined;
    const same = secondText?.normalize('NFKC').replace(/[\s.,!?，。！？]+/gu, '').toLowerCase() === fragment.toLowerCase();
    return { ...result, state: 'uncertain', text: undefined, review: { reason: 'short_repeated_fragment',
      original: { method: 'sensevoice', text: result.text },
      secondPass: secondText ? same ? 'same' : 'different' : fallback?.state === 'no_text' ? 'no_text' : 'unavailable',
      ...(secondText && !same ? { alternative: { method: 'whisper', text: secondText } } : {}) } };
  }
  return result;
}

type DocumentInspection = { format: 'pdf' | 'office'; status: 'accepted' | 'unsafe' | 'unavailable' | 'busy' };

export async function inspectDocument(mime: string, bytes: Uint8Array, signal?: AbortSignal, work?: MediaWorkScope): Promise<DocumentInspection | undefined> {
  if (mime === 'application/pdf') return { format: 'pdf', status: await inspectPdf(bytes, signal, work) };
  const office = officeOperation(mime);
  if (office !== 'docx' && office !== 'xlsx') return;
  const view = Buffer.from(bytes.buffer, bytes.byteOffset, bytes.byteLength);
  const { state } = await analyzeMedia(office, view, signal, { officePackageCheck: true, work });
  return { format: 'office', status: state === 'ready' ? 'accepted' : state === 'unavailable' || state === 'busy' ? state : 'unsafe' };
}

export async function analyzeVideo(bytes: Buffer, signal: AbortSignal | undefined,
  options: Omit<AnalysisOptions, 'audioMime'>): Promise<MediaAnalysis> {
  const analysis = await analyzeMedia('video', bytes, signal, options);
  if (!options.speechBudget) return analysis;
  signal?.throwIfAborted();
  if (analysis.state !== 'ready') return { ...analysis, audioTranscript: { state: analysis.state } };
  if (!analysis.hasAudio) {
    return { ...analysis, audioTranscript: { state: analysis.hasAudio === false ? 'no_audio' : 'unavailable' } };
  }
  const audioTranscript = await analyzeMedia('speech', bytes, signal, { ...options, audioMime: 'video/mp4',
    speechStartSeconds: options.speechStartSeconds ?? options.videoStartSeconds });
  return { ...analysis, audioTranscript };
}
