import { execFile } from 'node:child_process';
import { existsSync } from 'node:fs';
import { isAbsolute } from 'node:path';
import { fileURLToPath } from 'node:url';
import { record } from './wechat-api.js';
import type { MediaWorkScope } from './wechat-media-work.js';

const helper = fileURLToPath(new URL('../ops/wechat-pdf-inspect.py', import.meta.url));
const binary = process.env.MCP_QPDF_BINARY ?? fileURLToPath(new URL('../runtime/qpdf/bin/qpdf', import.meta.url));
export const maximumPdfBytes = 32 * 1024 * 1024;
export const maxPdfPages = 500;
export const maxPdfPagesPerRead = 2;
const blockedKeys = new Set([
  '/A', '/AA', '/OpenAction', '/JS', '/JavaScript', '/URI', '/AcroForm', '/XFA', '/RichMediaContent',
  '/EmbeddedFiles', '/EF', '/AF', '/RF', '/Collection', '/Ref', '/Encrypt', '/FFilter', '/FDecodeParms',
]);
const blockedNames = new Set([
  '/Action', '/JavaScript', '/URI', '/Launch', '/GoToR', '/GoToE',
  '/Named', '/SubmitForm', '/ImportData', '/AcroForm', '/XFA', '/Widget', '/3D', '/Screen', '/RichMedia',
  '/RichMediaContent', '/Rendition', '/Movie', '/Sound', '/EmbeddedFile', '/Filespec', '/FileAttachment', '/PS',
  '/PostScript', '/Crypt',
]);

export type PdfCheck = 'accepted' | 'unsafe' | 'unavailable' | 'busy';
type PdfInspection = { status: 'accepted'; pageCount: number } | { status: Exclude<PdfCheck, 'accepted'> };
let active = 0;

export function pdfCheckerAvailable() {
  return process.platform === 'linux' && isAbsolute(binary) && existsSync(binary) && existsSync(helper);
}

export function passivePdf(output: unknown): output is { pages: unknown[] } {
  const document = record(output);
  if (record(document.encrypt).encrypted !== false || !Array.isArray(document.pages)
    || document.pages.length < 1 || document.pages.length > maxPdfPages
    || !Array.isArray(document.qpdf) || document.qpdf.length !== 2) return false;
  const objects = record(document.qpdf[1]);
  const trailer = record(record(objects.trailer).value);
  if (typeof trailer['/Root'] !== 'string' || !Object.hasOwn(objects, 'obj:' + trailer['/Root'])
    || Object.hasOwn(trailer, '/Prev')) return false;
  const pending: unknown[] = [objects];
  for (let visited = 0; pending.length; visited++) {
    if (visited > 80_000) return false;
    const node = pending.pop();
    if (typeof node === 'string' && blockedNames.has(node)) return false;
    if (!node || typeof node !== 'object') continue;
    if (Array.isArray(node)) {
      for (const item of node) pending.push(item);
    } else {
      const children = record(node);
      if (Object.hasOwn(record(record(children.stream).dict), '/F')) return false;
      for (const [key, value] of Object.entries(children)) {
        if (blockedKeys.has(key)) return false;
        pending.push(value);
      }
    }
  }
  return true;
}

export async function inspectPdfDocument(bytes: Uint8Array, signal?: AbortSignal, work?: MediaWorkScope): Promise<PdfInspection> {
  if (work) return work(['inspect-pdf'], signal, workerSignal => inspectPdfDocument(bytes, workerSignal));
  const unsafe = { status: 'unsafe' } as const;
  if (bytes.length > maximumPdfBytes) return unsafe;
  const view = Buffer.from(bytes.buffer, bytes.byteOffset, bytes.byteLength);
  if (!/^%PDF-(?:1\.[0-7]|2\.0)[\r\n]/.test(view.subarray(0, 16).toString('latin1'))
    || !/[\r\n]%%EOF[\r\n\t\f ]*$/.test(view.subarray(-4096).toString('latin1'))) return unsafe;
  if (!pdfCheckerAvailable()) return { status: 'unavailable' };
  if (active >= 2) return { status: 'busy' };

  active++;
  try {
    return await new Promise<PdfInspection>((resolve) => {
      const child = execFile('/usr/bin/python3', ['-I', '-S', '-B', helper, binary], {
        encoding: 'utf8', timeout: 5000, killSignal: 'SIGKILL', maxBuffer: 2 * 1024 * 1024, signal, env: { LC_ALL: 'C' },
      }, (error, stdout) => {
        if (error) return resolve(error.code === 'ENOENT' ? { status: 'unavailable' } : unsafe);
        try {
          const document: unknown = JSON.parse(stdout);
          resolve(passivePdf(document) ? { status: 'accepted', pageCount: document.pages.length } : unsafe);
        } catch { resolve(unsafe); }
      });
      child.stdin?.on('error', () => undefined);
      child.stdin?.end(view);
    });
  } finally { active--; }
}

export async function inspectPdf(bytes: Uint8Array, signal?: AbortSignal, work?: MediaWorkScope): Promise<PdfCheck> {
  return (await inspectPdfDocument(bytes, signal, work)).status;
}
