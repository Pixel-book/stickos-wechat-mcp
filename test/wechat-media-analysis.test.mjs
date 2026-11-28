import assert from 'node:assert/strict';
import { execFile } from 'node:child_process';
import { existsSync } from 'node:fs';
import { mkdtemp, readFile, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import test from 'node:test';
import { promisify } from 'node:util';
import { analyzeMedia, analyzeVideo, documentTextOffsetLimit, inspectDocument, shortRepeatedSpeechFragment, speechAvailable } from '../dist/wechat-media-analysis.js';
import { officeMimeTypes } from '../dist/wechat-media.js';
import { MediaWork } from '../dist/wechat-media-work.js';
import { inspectPdf, pdfCheckerAvailable } from '../dist/wechat-pdf.js';
import { syntheticPdf } from '../ops/wechat-pdf-fixture.mjs';

const execute = promisify(execFile);
const linux = process.platform === 'linux';
const ffmpeg = '/usr/bin/ffmpeg';
const hasVideo = linux && existsSync(ffmpeg) && existsSync('/usr/bin/ffprobe');

test('local WebP sampling distinguishes timed deltas, a transparent still and truncated data', async () => {
  const bytes = await readFile(new URL('../ops/wechat-sticker-sample.webp', import.meta.url));
  const shared = new MediaWork().scope(['synthetic-webp']);
  let workerCount = 0;
  const work = (operation, signal, run) => shared(operation, signal, workerSignal => {
    workerCount++;
    return run(workerSignal);
  });
  const [animation, duplicate] = await Promise.all([
    analyzeMedia('sticker', bytes, undefined, { work }),
    analyzeMedia('sticker', bytes, undefined, { work }),
  ]);
  assert.deepEqual(duplicate, animation);
  assert.equal(workerCount, linux ? 1 : 0);
  const installed = hasVideo && await execute('/usr/bin/python3', ['-I', '-S', '-B', '-c',
    'import ctypes; ctypes.CDLL("libwebpdemux.so.2")']).then(() => true, () => false);
  if (!installed) {
    assert.equal(animation.state, 'unavailable');
    return;
  }
  assert.equal(animation.state, 'ready');
  assert.equal(animation.stickerAnimation.format, 'webp');
  assert.equal(animation.stickerAnimation.durationMilliseconds, 1160);
  const frames = animation.stickerAnimation.frames;
  assert.deepEqual(frames.map(frame => [frame.frameNumber, frame.atMilliseconds, frame.durationMilliseconds]),
    [[1, 0, 180], [2, 180, 410], [3, 590, 570]]);
  assert.equal(new Set(frames.map(frame => frame.bytes.toString('base64'))).size, 3);
  assert.equal((await analyzeMedia('sticker', bytes.subarray(0, -1))).state, 'unsafe_or_invalid');

  // A lossless, transparent 49x31 still with a single colored rectangle.
  const still = Buffer.from('UklGRjAAAABXRUJQVlA4TCMAAAAvMIAHEA8wkYMxZvMf8FATAAkD/UvShHvoH9H/CUBUNs/6EAA=', 'base64');
  const decoded = await analyzeMedia('sticker', still);
  assert.equal(decoded.state, 'ready');
  assert.equal(decoded.stickerAnimation.durationMilliseconds, 0);
  assert.deepEqual(decoded.stickerAnimation.frames.map(frame => [frame.atMilliseconds, frame.durationMilliseconds]), [[0, 0]]);
  assert.equal(decoded.stickerAnimation.frames[0].bytes[0], 0xff);
});

async function zip(parts) {
  const program = 'import base64,io,json,sys,zipfile\n'
    + 'out=io.BytesIO()\n'
    + 'with zipfile.ZipFile(out,"w",zipfile.ZIP_DEFLATED) as z:\n'
    + ' for name,data in json.load(sys.stdin).items(): z.writestr(name,base64.b64decode(data["base64"],validate=True) if isinstance(data,dict) else data)\n'
    + 'sys.stdout.buffer.write(out.getvalue())';
  return await new Promise((resolve, reject) => {
    const child = execFile('/usr/bin/python3', ['-I', '-S', '-B', '-c', program], { encoding: 'buffer', timeout: 5000 },
      (error, stdout) => error ? reject(error) : resolve(stdout));
    child.stdin?.on('error', reject);
    child.stdin?.end(JSON.stringify(parts));
  });
}

test('local Office extraction reads actual Word and Excel content and rejects unsafe archives', async () => {
  if (!linux) return assert.equal((await analyzeMedia('docx', Buffer.from('fixture'))).state, 'unavailable');
  const word = 'http://schemas.openxmlformats.org/wordprocessingml/2006/main';
  const sheet = 'http://schemas.openxmlformats.org/spreadsheetml/2006/main';
  const rel = 'http://schemas.openxmlformats.org/officeDocument/2006/relationships';
  const types = { '[Content_Types].xml': '<Types/>' };
  const document = { ...types, 'word/document.xml': `<w:document xmlns:w="${word}"><w:body><w:p><w:r><w:t>作业通知</w:t>`
    + '</w:r></w:p></w:body></w:document>' };
  assert.equal((await analyzeMedia('docx', await zip(document))).text, '作业通知');
  const workbook = await zip({ ...types,
    'xl/workbook.xml': `<workbook xmlns="${sheet}" xmlns:r="${rel}"><sheets><sheet name="作业表" r:id="rId7"/></sheets></workbook>`,
    'xl/_rels/workbook.xml.rels': `<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships"><Relationship Id="rId7" Type="${rel}/worksheet" Target="worksheets/sheet5.xml"/></Relationships>`,
    'xl/sharedStrings.xml': `<sst xmlns="${sheet}"><si><t>笔记第二页</t></si></sst>`,
    'xl/worksheets/sheet5.xml': `<worksheet xmlns="${sheet}"><sheetData><row><c r="A1" t="s"><v>0</v></c><c r="B1"><f>1+2</f></c></row></sheetData></worksheet>`,
  });
  const xlsx = await analyzeMedia('xlsx', workbook);
  assert.match(xlsx.text, /\[作业表\]\nA1 笔记第二页\tB1 \[公式无缓存值\]/);
  assert.equal((await analyzeMedia('docx', await zip({ ...document, '../escape.xml': '<x/>' }))).state, 'unsafe_or_invalid');
  assert.equal((await analyzeMedia('docx', await zip({ ...document, 'word/vbaProject.bin': 'synthetic' }))).state, 'unsafe_or_invalid');
  assert.equal((await analyzeMedia('docx', await zip({ ...document, 'word/document.xml': '<!DOCTYPE a><a/>' }))).state, 'unsafe_or_invalid');
  assert.equal((await analyzeMedia('docx', await zip({ ...document, 'word/oversized.xml': 'a'.repeat(150_000) }))).state, 'unsafe_or_invalid');
});

test('Office image pages read embedded raster drawings and report their visible locations and OCR', async () => {
  for (const [kind, locations, tail] of [
    ['docx', [{ paragraph: 2 }, { paragraph: 3 }, { paragraph: 4 }], 'RIVER AMBER 739215'],
    ['xlsx', ['B2', 'E7', 'A13'].map(cell => ({ sheet: 'Picture plan', cell })), 'ORBIT FIR 473982'],
  ]) {
    const bytes = await readFile(new URL('../ops/wechat-office-image-sample.' + kind, import.meta.url));
    const analyze = (page, mode = 'image') => analyzeMedia(kind, bytes, undefined, { documentOffset: 0, officeImages: { page, mode } });
    const first = await analyze(1);
    if (!linux) { assert.equal(first.state, 'unavailable'); continue; }
    assert.equal((await inspectDocument(officeMimeTypes[kind], bytes)).status, 'accepted');
    assert.equal(first.state, 'ready');
    assert.equal(first.officeImages.nextPage, 2);
    assert.equal(first.officeImages.items.length, 2);
    const last = await analyze(2);
    assert.equal(last.officeImages.nextPage, null);
    for (const [index, item] of [...first.officeImages.items, ...last.officeImages.items].entries()) {
      assert.equal(item.index, index + 1);
      assert.deepEqual(Object.fromEntries(Object.keys(locations[index]).map(key => [key, item[key]])), locations[index]);
      if (!existsSync(ffmpeg)) {
        assert.equal(item.state, 'unavailable');
        assert.equal(item.bytes, undefined);
        continue;
      }
      assert.equal(item.state, 'ready');
      assert.equal(item.width, 960);
      assert.equal(item.height, 360);
      assert.equal(item.bytes.readUInt16BE(0), 0xffd8);
      assert.equal(item.bytes.readUInt16BE(item.bytes.length - 2), 0xffd9);
      assert.ok(item.bytes.length <= 512 * 1024);
      assert.equal(item.text, undefined);
    }
    assert.deepEqual((await analyze(3)).officeImages, { page: 3, state: 'out_of_range', nextPage: null, items: [] });
    const result = (await analyze(2, 'ocr')).officeImages.items[0];
    assert.equal(result.bytes, undefined);
    if (existsSync(ffmpeg) && existsSync('/usr/bin/tesseract')) {
      assert.equal(result.state, 'ready');
      assert.ok(result.text.includes(tail));
      assert.ok(!last.text.includes(tail));
    }
  }
});

test('Office image extraction keeps deleted, hidden, cropped and external pixels out of tool results', async () => {
  if (!linux) return assert.equal((await analyzeMedia('docx', Buffer.from('fixture'), undefined,
    { officeImages: { page: 1, mode: 'image' } })).state, 'unavailable');
  const word = 'http://schemas.openxmlformats.org/wordprocessingml/2006/main';
  const rel = 'http://schemas.openxmlformats.org/officeDocument/2006/relationships';
  const drawing = 'http://schemas.openxmlformats.org/drawingml/2006/';
  const element = (id, crop = '') => '<w:drawing><wp:inline><wp:docPr id="1" name="Example"/>'
    + `<pic:pic><pic:blipFill><a:blip r:embed="${id}"/>${crop}</pic:blipFill></pic:pic></wp:inline></w:drawing>`;
  const png = await readFile(new URL('../ops/wechat-media-sample.png', import.meta.url));
  const doc = await zip({
    '[Content_Types].xml': '<Types/>',
    'word/document.xml': `<w:document xmlns:w="${word}" xmlns:wp="${drawing}wordprocessingDrawing" xmlns:a="${drawing}main" xmlns:pic="${drawing}picture" xmlns:r="${rel}">`
      + '<w:body><w:p><w:r><w:t>Only authorized embedded previews</w:t></w:r></w:p>'
      + '<w:p><w:del><w:r>' + element('local') + '</w:r></w:del><w:r><w:rPr><w:vanish/></w:rPr>' + element('local') + '</w:r></w:p>'
      + '<w:p><w:r>' + element('remote') + element('local', '<a:srcRect l="1000"/>') + '</w:r></w:p>'
      + '<w:p><w:r>' + element('missing') + '</w:r></w:p></w:body></w:document>',
    'word/_rels/document.xml.rels': '<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">'
      + `<Relationship Id="remote" Type="${rel}/image" TargetMode="External" Target="https://never-resolve.invalid/photo.png"/>`
      + `<Relationship Id="local" Type="${rel}/image" Target="media/photo.png"/>`
      + `<Relationship Id="missing" Type="${rel}/image" Target="../../unavailable.png"/></Relationships>`,
    'word/media/photo.png': { base64: png.toString('base64') },
  });
  const first = await analyzeMedia('docx', doc, undefined, { documentOffset: 0, officeImages: { page: 1, mode: 'image' } });
  assert.match(first.text, /Only authorized embedded previews/);
  assert.equal(first.officeImages.nextPage, 2);
  assert.deepEqual(first.officeImages.items, [
    { paragraph: 3, index: 1, state: 'unavailable', reason: 'embedded_image_missing' },
    { paragraph: 3, index: 2, state: 'unsupported', reason: 'cropped' },
  ]);
  const last = await analyzeMedia('docx', doc, undefined, { officeImages: { page: 2, mode: 'ocr' } });
  assert.deepEqual(last.officeImages.items, [{ paragraph: 4, index: 3, state: 'unavailable', reason: 'embedded_image_missing' }]);
  assert.equal(last.officeImages.nextPage, null);
  assert.doesNotMatch(JSON.stringify([first, last]), /never-resolve|photo\.png|base64/);
});

test('paged Word text crosses a Unicode boundary and includes text in tables', async () => {
  if (!linux) return assert.equal((await analyzeMedia('docx', Buffer.from('fixture'), undefined, { documentOffset: 0 })).state, 'unavailable');
  const first = 'a'.repeat(11_999) + '🧪';
  const word = 'http://schemas.openxmlformats.org/wordprocessingml/2006/main';
  const document = await zip({ '[Content_Types].xml': '<Types/>',
    'word/document.xml': `<w:document xmlns:w="${word}"><w:body><w:p><w:r><w:t>${first}交表</w:t></w:r></w:p>`
      + '<w:tbl><w:tr><w:tc><w:p><w:r><w:t>核对&#x202E;末尾</w:t></w:r></w:p></w:tc></w:tr></w:tbl></w:body></w:document>',
  });
  const page = await analyzeMedia('docx', document, undefined, { documentOffset: 0 });
  assert.equal(page.text, first);
  assert.equal(page.truncated, true);
  assert.deepEqual(page.documentPage, { startOffset: 0, endOffset: 12_000, nextOffset: 12_000 });
  const last = await analyzeMedia('docx', document, undefined, { documentOffset: page.documentPage.nextOffset });
  assert.equal(last.text, '交表\n核对末尾');
  assert.equal(last.truncated, false);
  assert.deepEqual(last.documentPage, { startOffset: 12_000, endOffset: 12_007, nextOffset: null });
  assert.equal((await analyzeMedia('docx', document, undefined, { documentOffset: 12_008 })).state, 'out_of_range');
  const malformed = await zip({ '[Content_Types].xml': '<Types/>', 'word/document.xml': '<!DOCTYPE word><document/>' });
  assert.equal((await analyzeMedia('docx', malformed, undefined, { documentOffset: 0 })).state, 'unsafe_or_invalid');
});

test('paged Excel text includes long cells, late columns, later sheets and stored formula results', async () => {
  if (!linux) return assert.equal((await analyzeMedia('xlsx', Buffer.from('fixture'), undefined, { documentOffset: 0 })).state, 'unavailable');
  const workbook = await readFile(new URL('../ops/wechat-document-paged-sample.xlsx', import.meta.url));
  assert.equal((await inspectDocument(officeMimeTypes.xlsx, workbook)).status, 'accepted');
  let offset = 0;
  const pages = [];
  do {
    const page = await analyzeMedia('xlsx', workbook, undefined, { documentOffset: offset });
    assert.equal(page.state, 'ready');
    assert.equal(page.documentPage.startOffset, offset);
    assert.equal(page.documentPage.endOffset, offset + Array.from(page.text).length);
    pages.push(page.text);
    offset = page.documentPage.nextOffset;
  } while (offset !== null && pages.length < 5);
  assert.deepEqual(pages.map(page => Array.from(page).length), [12_000, 12_000, 12_000, 31]);
  assert.equal(offset, null);
  assert.match(pages[0], /A1 LENGTH CHECK 581620/);
  assert.doesNotMatch(pages[0], /RIVER OPAL/);
  const text = pages.join('');
  assert.match(text, /BO1 Late worksheet cell RIVER OPAL 261574/);
  assert.match(text, /B2 3\tC2 \[公式无缓存值\]\n\[Final room\]\nA1 Final sheet STONE WAVE 846529$/);
  assert.match(pages.at(-1), /STONE WAVE 846529$/);
  assert.doesNotMatch(text, /B2\*2/);
});

test('expanded shared spreadsheet strings report the document-wide text cap', async () => {
  if (!linux) return assert.equal((await analyzeMedia('xlsx', Buffer.from('fixture'), undefined, { documentOffset: 0 })).state, 'unavailable');
  const sheet = 'http://schemas.openxmlformats.org/spreadsheetml/2006/main';
  const rel = 'http://schemas.openxmlformats.org/officeDocument/2006/relationships';
  const rows = Array.from({ length: 900 }, (_, index) => `<row><c r="A${index + 1}" t="s"><v>0</v></c></row>`).join('');
  const workbook = await zip({ '[Content_Types].xml': '<Types/>',
    'xl/workbook.xml': `<workbook xmlns="${sheet}" xmlns:r="${rel}"><sheets><sheet name="Test" r:id="rId1"/></sheets></workbook>`,
    'xl/_rels/workbook.xml.rels': `<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships"><Relationship Id="rId1" Type="${rel}/worksheet" Target="worksheets/sheet1.xml"/></Relationships>`,
    'xl/sharedStrings.xml': `<sst xmlns="${sheet}"><si><t>${'a'.repeat(19_000)}</t></si></sst>`,
    'xl/worksheets/sheet1.xml': `<worksheet xmlns="${sheet}"><sheetData>${rows}</sheetData></worksheet>`,
  });
  const startOffset = documentTextOffsetLimit - 20;
  const page = await analyzeMedia('xlsx', workbook, undefined, { documentOffset: startOffset });
  assert.equal(page.state, 'ready');
  assert.equal(page.text.length, 20);
  assert.equal(page.truncated, true);
  assert.deepEqual(page.documentPage, { startOffset, endOffset: documentTextOffsetLimit, nextOffset: null, sourceTextLimited: true });
});

test('Office original delivery validates the whole package and preserves local text extraction separately', async () => {
  const word = await readFile(new URL('../ops/wechat-media-sample.docx', import.meta.url));
  const workbook = await readFile(new URL('../ops/wechat-media-sample.xlsx', import.meta.url));
  assert.equal((await inspectDocument(officeMimeTypes.docx, word)).status, linux ? 'accepted' : 'unavailable');
  assert.equal((await inspectDocument(officeMimeTypes.xlsx, workbook)).status, linux ? 'accepted' : 'unavailable');
  if (!linux) return;
  assert.equal((await inspectDocument(officeMimeTypes.docx, workbook)).status, 'unsafe');
  assert.equal((await inspectDocument(officeMimeTypes.docx, word.subarray(0, -2))).status, 'unsafe');
  const pkg = 'http://schemas.openxmlformats.org/package/2006';
  const rel = 'http://schemas.openxmlformats.org/officeDocument/2006/relationships';
  const content = {
    '[Content_Types].xml': `<Types xmlns="${pkg}/content-types"><Default Extension="xml" ContentType="application/xml"/>`
      + '<Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/>'
      + '<Override PartName="/word/document.xml" ContentType="application/vnd.openxmlformats-officedocument.wordprocessingml.document.main+xml"/></Types>',
    '_rels/.rels': `<Relationships xmlns="${pkg}/relationships"><Relationship Id="rId1" Type="${rel}/officeDocument" Target="word/document.xml"/></Relationships>`,
    'word/document.xml': '<w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main">'
      + '<w:body><w:p><w:r><w:t>合成通知</w:t></w:r></w:p></w:body></w:document>',
  };
  const withLink = await zip({ ...content,
    'word/_rels/document.xml.rels': `<Relationships xmlns="${pkg}/relationships"><Relationship Id="rId2" Type="${rel}/hyperlink" TargetMode="External" Target="https://example.invalid/fixture"/></Relationships>`,
  });
  assert.equal((await analyzeMedia('docx', withLink)).text, '合成通知');
  assert.equal((await inspectDocument(officeMimeTypes.docx, withLink)).status, 'unsafe');
  const embedded = await zip({ ...content, 'word/embeddings/sample.xml': '<fixture/>' });
  assert.equal((await inspectDocument(officeMimeTypes.docx, embedded)).status, 'unsafe');
  const unreadXml = await zip({ ...content, 'word/styles.xml': '<!DOCTYPE styles><styles/>' });
  assert.equal((await inspectDocument(officeMimeTypes.docx, unreadXml)).status, 'unsafe');
});

test('local legacy Office reads Word text and Excel cached values without opening embedded links', async () => {
  const word = await readFile(new URL('../ops/wechat-media-sample.doc', import.meta.url));
  const workbook = await readFile(new URL('../ops/wechat-media-sample.xls', import.meta.url));
  const doc = await analyzeMedia('doc', word);
  const xls = await analyzeMedia('xls', workbook);
  const installed = linux && existsSync(new URL('../runtime/legacy-office/xlrd/__init__.py', import.meta.url));
  if (!installed) {
    assert.equal(doc.state, 'unavailable');
    assert.equal(xls.state, 'unavailable');
    return;
  }
  assert.equal(doc.state, 'ready');
  assert.equal(doc.method, 'doc');
  assert.match(doc.text, /周五交图书借阅表/);
  assert.match(doc.text, /查看表格说明/);
  assert.doesNotMatch(doc.text, /HYPERLINK|example\.invalid/);
  assert.equal(xls.state, 'ready');
  assert.equal(xls.method, 'xls');
  assert.match(xls.text, /\[借阅安排\].*A2 图书借阅表\tB2 周五\tC2 3/s);
  assert.equal((await analyzeMedia('doc', workbook)).state, 'unsafe_or_invalid');
  assert.equal((await analyzeMedia('xls', word)).state, 'unsafe_or_invalid');
  assert.equal((await analyzeMedia('doc', word.subarray(0, 512))).state, 'unsafe_or_invalid');
  const encrypted = Buffer.from(word);
  const fib = encrypted.indexOf(Buffer.from([0xec, 0xa5]));
  assert.ok(fib >= 512);
  assert.equal(encrypted.readUInt16LE(fib + 32), 14);
  encrypted.writeUInt16LE(encrypted.readUInt16LE(fib + 10) | 0x0100, fib + 10);
  assert.equal((await analyzeMedia('doc', encrypted)).state, 'unsupported');
  assert.equal((await analyzeMedia('doc', encrypted, undefined, { documentOffset: 0 })).state, 'unsupported');
  const macroSheet = Buffer.from(workbook);
  const name = macroSheet.indexOf(Buffer.from('借阅安排', 'utf16le'));
  assert.ok(name > 512);
  assert.equal(macroSheet.readUInt16LE(name - 12), 0x0085);
  macroSheet[name - 3] = 1;
  assert.equal((await analyzeMedia('xls', macroSheet)).state, 'unsupported');
  assert.equal((await analyzeMedia('xls', macroSheet, undefined, { documentOffset: 0 })).state, 'unsupported');
  assert.equal((await analyzeMedia('xls', Buffer.alloc(8 * 1024 * 1024 + 1))).state, 'unsafe_or_invalid');
});

test('paged binary Office preserves visible fields and reads later rows and sheets to the end', async () => {
  const installed = linux && existsSync(new URL('../runtime/legacy-office/xlrd/__init__.py', import.meta.url));
  for (const [kind, count, ending] of [['doc', 6, /DOC last line COPPER HARBOR 728615\n$/], ['xls', 4, /TIDAL DOT 994373$/]]) {
    const file = await readFile(new URL('../ops/wechat-document-paged-sample.' + kind, import.meta.url));
    const preview = await analyzeMedia(kind, file);
    if (!installed) {
      assert.equal((await analyzeMedia(kind, file, undefined, { documentOffset: 0 })).state, 'unavailable');
      continue;
    }
    assert.equal(preview.truncated, true);
    assert.equal(preview.documentPage, undefined);
    assert.doesNotMatch(preview.text, ending);
    let offset = 0;
    const pages = [];
    do {
      const page = await analyzeMedia(kind, file, undefined, { documentOffset: offset });
      assert.equal(page.state, 'ready');
      assert.equal(page.documentPage.startOffset, offset);
      assert.equal(page.documentPage.endOffset - offset, Array.from(page.text).length);
      pages.push(page.text);
      offset = page.documentPage.nextOffset;
    } while (offset !== null && pages.length <= count);
    assert.equal(offset, null);
    assert.equal(pages.length, count);
    assert.match(pages.at(-1), ending);
    const text = pages.join('');
    if (kind === 'doc') {
      assert.match(text, /这是可见的借阅单说明/);
      assert.match(text, /校验一行 🧪 换段后继续/);
      assert.match(text, /周五午休前把橙色借阅卡交到二楼阅览室/);
      assert.doesNotMatch(text, /HYPERLINK|example\.invalid|field-instruction/);
    } else {
      assert.match(text, /A1 LENGTH CHECK 581620/);
      assert.match(text, /BO1 Late worksheet cell RIVER OPAL 261574/);
      assert.match(text, /B2 3\tC2 6\tD2 FALSE\nA1001 Late row LINEN TRAIL 397201\n\[Final room\]/);
    }
  }
});

test('the installed Poppler and OCR tools extract synthetic text entirely locally', async () => {
  const pdf = await analyzeMedia('pdf', syntheticPdf());
  if (linux && existsSync('/usr/bin/pdftotext')) {
    assert.match(pdf.text, /Synthetic StickOS PDF/);
    assert.equal(pdf.pageLimit, 30);
  } else assert.equal(pdf.state, 'unavailable');
  if (!hasVideo || !existsSync('/usr/bin/tesseract')) return;
  const { stdout: png } = await execute(ffmpeg, ['-nostdin', '-v', 'error', '-f', 'lavfi', '-i', 'color=c=white:s=540x180',
    '-vf', 'drawtext=fontfile=/usr/share/fonts/truetype/dejavu/DejaVuSans.ttf:text=CLASS NOTICE:x=32:y=50:fontsize=48:fontcolor=black',
    '-frames:v', '1', '-threads', '1', '-f', 'image2pipe', '-c:v', 'png', 'pipe:1'], { encoding: 'buffer', timeout: 5000 });
  const ocr = await analyzeMedia('ocr', png);
  assert.match(ocr.text, /CLASS\s+NOTICE/i);
  const chineseFont = '/usr/share/fonts/opentype/noto/NotoSansCJK-Bold.ttc';
  if (existsSync(chineseFont)) {
    const { stdout: notice } = await execute(ffmpeg, ['-nostdin', '-v', 'error', '-f', 'lavfi', '-i', 'color=c=white:s=540x180',
      '-vf', `drawtext=fontfile=${chineseFont}:text=明天交数学作业:x=32:y=45:fontsize=48:fontcolor=black`,
      '-frames:v', '1', '-threads', '1', '-f', 'image2pipe', '-c:v', 'png', 'pipe:1'], { encoding: 'buffer', timeout: 5000 });
    const recognized = await analyzeMedia('ocr', notice);
    assert.match(recognized.text.replace(/\s+/g, ''), /数学作业/);
  }
});

test('local video extracts duration, representative frames and embedded text subtitles', async () => {
  if (!hasVideo) return;
  const fixture = await mkdtemp(join(tmpdir(), 'stickos-video-fixture-'));
  try {
    const subtitle = join(fixture, 'caption.srt');
    const video = join(fixture, 'notice.mp4');
    await writeFile(subtitle, '1\n00:00:00,000 --> 00:00:02,000\nHomework page three\n', { mode: 0o600 });
    await execute(ffmpeg, ['-nostdin', '-v', 'error', '-f', 'lavfi', '-i', 'color=c=blue:s=320x160:r=10:d=3',
      '-i', subtitle, '-c:v', 'mpeg4', '-c:s', 'mov_text', '-threads', '1', '-t', '3', video], { timeout: 5000 });
    const result = await analyzeMedia('video', await readFile(video), undefined, { videoText: true });
    assert.equal(result.state, 'ready');
    assert.equal(result.width, 320);
    assert.equal(result.height, 160);
    assert.equal(result.durationSeconds, 3);
    assert.deepEqual(result.frames.map(frame => frame.atSeconds), [0, 1.5]);
    assert.match(result.subtitles.text, /Homework page three/);
    assert.equal(result.frameOcr, undefined);
    assert.deepEqual((await readFile(video)).subarray(4, 8).toString(), 'ftyp');
  } finally { await rm(fixture, { recursive: true, force: true }); }
});

test('video windows seek the selected frames and keep only overlapping timed subtitles', async () => {
  if (!hasVideo) return;
  const bytes = await readFile(new URL('../ops/wechat-media-sample-video-window.mp4', import.meta.url));
  const first = await analyzeMedia('video', bytes, undefined, { videoStartSeconds: 0, videoText: true });
  assert.deepEqual(first.videoSegment, { startSeconds: 0, endSeconds: 45, nextStartSeconds: 45 });
  assert.deepEqual(first.frames.map(frame => frame.atSeconds), [0, 22.5]);
  assert.deepEqual(first.subtitles.cues, [
    { startSeconds: 0, endSeconds: 4, text: 'BRING A RULER' },
    { startSeconds: 43, endSeconds: 45, text: 'KEEP THE PRACTICE SHEET' },
  ]);
  const last = await analyzeMedia('video', bytes, undefined, { videoStartSeconds: first.videoSegment.nextStartSeconds, videoText: true });
  assert.deepEqual(last.videoSegment, { startSeconds: 45, endSeconds: 60, nextStartSeconds: null });
  assert.deepEqual(last.frames.map(frame => frame.atSeconds), [45, 52.5]);
  assert.deepEqual(last.subtitles.cues, [
    { startSeconds: 45, endSeconds: 48, text: 'KEEP THE PRACTICE SHEET' },
    { startSeconds: 50, endSeconds: 55, text: 'HAND IN ON FRIDAY' },
  ]);
  assert.doesNotMatch(last.subtitles.text, /BRING A RULER/);
  if (existsSync('/usr/bin/tesseract')) {
    assert.match(first.frameOcr[0].text, /START LILAC 428760/);
    assert.match(last.frameOcr[0].text, /END CEDAR 907314/);
    assert.doesNotMatch(last.frameOcr[0].text, /START LILAC/);
  }
  const tail = await analyzeMedia('video', bytes, undefined, { videoStartSeconds: 59 });
  assert.deepEqual(tail.videoSegment, { startSeconds: 59, endSeconds: 60, nextStartSeconds: null });
  assert.deepEqual(tail.frames.map(frame => frame.atSeconds), [59]);
  assert.equal(tail.subtitles, undefined);
  assert.deepEqual(await analyzeMedia('video', bytes, undefined, { videoStartSeconds: 60, videoText: true }),
    { state: 'out_of_range', durationSeconds: 60 });
});

test('video frame OCR reads bounded timestamped Chinese captions when subtitle tracks are absent', async () => {
  const video = await readFile(new URL('../ops/wechat-media-sample.mp4', import.meta.url));
  const framesOnly = await analyzeMedia('video', video);
  if (!hasVideo) {
    assert.ok(framesOnly.state === 'unavailable' || framesOnly.frames?.length === 0);
    return;
  }
  assert.equal(framesOnly.state, 'ready');
  assert.equal(framesOnly.frameOcr, undefined);
  assert.equal(framesOnly.durationSeconds, 4);
  assert.deepEqual(framesOnly.frames.map(frame => frame.atSeconds), [0, 2]);
  const result = await analyzeMedia('video', video, undefined, { videoText: true });
  assert.equal(result.subtitles.state, 'unavailable');
  assert.deepEqual(result.frameOcr.map(frame => frame.atSeconds), [0, 2]);
  if (!existsSync('/usr/bin/tesseract')) {
    assert.deepEqual(result.frameOcr.map(frame => frame.state), ['unavailable', 'unavailable']);
    return;
  }
  for (const [index, expected] of ['周三带科学记录本', '第二节到实验室'].entries()) {
    const frame = result.frameOcr[index];
    assert.equal(frame.state, 'ready');
    assert.match(frame.text.replace(/\s/g, ''), new RegExp(expected));
    assert.equal(frame.truncated, false);
  }
  const { stdout: blank } = await execute(ffmpeg, ['-nostdin', '-v', 'error', '-f', 'lavfi', '-i', 'color=s=320x160:r=10:d=1',
    '-c:v', 'mpeg4', '-threads', '1', '-movflags', 'frag_keyframe+empty_moov', '-f', 'mp4', 'pipe:1'], { encoding: 'buffer', timeout: 5000 });
  const noText = await analyzeMedia('video', blank, undefined, { videoText: true });
  assert.equal(noText.state, 'ready');
  assert.deepEqual(noText.frameOcr, [{ atSeconds: 0, state: 'no_text', text: '', truncated: false }]);
});

test('video speech uses the seekable audio track and the existing 45-second transcription limit', async () => {
  const sample = await readFile(new URL('../ops/wechat-media-sample-speech.mp4', import.meta.url));
  assert.ok(sample.indexOf('moov') > sample.indexOf('mdat'));
  const speechBudget = { remainingTranscripts: 1 };
  const options = { videoText: true, speechLanguage: 'zh', speechBudget };
  const result = await analyzeVideo(sample, undefined, options);
  if (!hasVideo) {
    assert.equal(result.audioTranscript.state, 'unavailable');
    assert.equal(speechBudget.remainingTranscripts, 1);
    return;
  }
  assert.equal(result.hasAudio, true);
  assert.equal(result.subtitles.state, 'unavailable');
  if (!speechAvailable('zh')) {
    assert.equal(result.audioTranscript.state, 'unavailable');
    assert.equal(speechBudget.remainingTranscripts, 1);
    return;
  }
  assert.equal(result.audioTranscript.state, 'ready');
  assert.equal(result.audioTranscript.truncated, false);
  if (existsSync(new URL('../runtime/sensevoice/model.int8.onnx', import.meta.url))) {
    assert.equal(result.audioTranscript.method, 'sensevoice');
    assert.match(result.audioTranscript.text, /周五下午[3三]点前交科学实验报告/);
  }
  assert.equal(speechBudget.remainingTranscripts, 0);
  const noTrack = await readFile(new URL('../ops/wechat-media-sample.mp4', import.meta.url));
  assert.deepEqual((await analyzeVideo(noTrack, undefined, options)).audioTranscript, { state: 'no_audio' });
  assert.deepEqual((await analyzeVideo(sample, undefined, options)).audioTranscript, { state: 'batch_limit' });
  const { stdout: silence } = await execute(ffmpeg, ['-nostdin', '-v', 'error', '-f', 'lavfi', '-i', 'color=s=120x80:r=2',
    '-f', 'lavfi', '-i', 'anullsrc=r=16000:cl=mono', '-t', '46', '-c:v', 'mpeg4', '-c:a', 'aac', '-threads', '1',
    '-movflags', 'frag_keyframe+empty_moov', '-f', 'mp4', 'pipe:1'], { encoding: 'buffer', timeout: 5000 });
  const clipped = await analyzeMedia('speech', silence, undefined, { audioMime: 'video/mp4', speechLanguage: 'zh' });
  assert.equal(clipped.state, 'no_text');
  assert.equal(clipped.truncated, true);
  assert.equal(clipped.text, '');
  assert.deepEqual(clipped.segment, { startSeconds: 0, durationSeconds: 45, nextStartSeconds: 45 });
  const largeSilentClip = Buffer.alloc(9 * 1024 * 1024);
  silence.copy(largeSilentClip);
  largeSilentClip.writeUInt32BE(largeSilentClip.length - silence.length, silence.length);
  largeSilentClip.write('free', silence.length + 4, 'ascii');
  const silentTail = await analyzeMedia('speech', largeSilentClip, undefined,
    { audioMime: 'video/mp4', speechLanguage: 'zh', videoStartSeconds: 45, speechStartSeconds: 45 });
  assert.equal(silentTail.state, 'no_text');
  assert.equal(silentTail.segment.startSeconds, 45);
  assert.ok(silentTail.segment.durationSeconds > 0 && silentTail.segment.durationSeconds < 2);
  assert.equal(silentTail.segment.nextStartSeconds, null);
});

test('speech segments distinguish the last spoken window, silence and exact EOF', async () => {
  if (!hasVideo || !speechAvailable('zh')) return;
  const fixture = new URL('../ops/wechat-media-sample-speech-long.mp4', import.meta.url);
  const video = await readFile(fixture);
  const options = { audioMime: 'video/mp4', speechLanguage: 'zh' };
  const first = await analyzeMedia('speech', video, undefined, options);
  assert.equal(first.state, 'ready');
  assert.deepEqual(first.segment, { startSeconds: 0, durationSeconds: 45, nextStartSeconds: 45 });
  const last = await analyzeMedia('speech', video, undefined, { ...options, speechStartSeconds: first.segment.nextStartSeconds });
  assert.equal(last.state, 'ready');
  assert.equal(last.segment.startSeconds, 45);
  assert.ok(last.segment.durationSeconds > 5 && last.segment.durationSeconds < 6);
  assert.equal(last.segment.nextStartSeconds, null);
  assert.equal(last.truncated, false);
  const atEnd = await analyzeMedia('speech', video, undefined, { ...options, speechStartSeconds: 80 });
  assert.equal(atEnd.state, 'out_of_range');
  assert.deepEqual(atEnd.segment, { startSeconds: 80, durationSeconds: 0, nextStartSeconds: null });
  assert.equal(atEnd.text, undefined);
  const mandarin = existsSync(new URL('../runtime/sensevoice/model.int8.onnx', import.meta.url));
  if (mandarin) {
    assert.match(first.text, /红色笔记本放在讲台/);
    assert.doesNotMatch(first.text, /图书馆集合/);
    assert.match(last.text, /学校图书馆集合/);
    assert.doesNotMatch(last.text, /红色笔记本/);
  }
  for (const [format, codec, mime] of [['wav', 'pcm_s16le', 'audio/wav'], ['ogg', 'libopus', 'audio/ogg'], ['mp3', 'libmp3lame', 'audio/mpeg']]) {
    const { stdout: voice } = await execute(ffmpeg, ['-nostdin', '-v', 'error', '-i', fileURLToPath(fixture),
      '-map', '0:a:0', '-c:a', codec, '-f', format, 'pipe:1'], { encoding: 'buffer', timeout: 5000, maxBuffer: 3 * 1024 * 1024 });
    const page = await analyzeMedia('speech', voice, undefined, { audioMime: mime, speechLanguage: 'zh', speechStartSeconds: 45 });
    assert.equal(page.state, 'ready', mime);
    assert.equal(page.segment.startSeconds, 45, mime);
    assert.equal(page.segment.nextStartSeconds, null, mime);
    if (mandarin) assert.match(page.text, /学校图书馆集合/, mime);
  }
  const { stdout: exact } = await execute(ffmpeg, ['-nostdin', '-v', 'error', '-f', 'lavfi', '-i', 'anullsrc=r=16000:cl=mono',
    '-t', '45', '-c:a', 'pcm_s16le', '-f', 'wav', 'pipe:1'], { encoding: 'buffer', timeout: 5000, maxBuffer: 3 * 1024 * 1024 });
  const exactEnd = await analyzeMedia('speech', exact, undefined, { audioMime: 'audio/wav', speechLanguage: 'zh' });
  assert.equal(exactEnd.state, 'no_text');
  assert.deepEqual(exactEnd.segment, { startSeconds: 0, durationSeconds: 45, nextStartSeconds: null });
  assert.equal(exactEnd.truncated, false);
  const pastSilence = await analyzeMedia('speech', exact, undefined,
    { audioMime: 'audio/wav', speechLanguage: 'zh', speechStartSeconds: 45 });
  assert.deepEqual(pastSilence, { state: 'out_of_range', segment: { startSeconds: 45, durationSeconds: 0, nextStartSeconds: null } });
});

test('PDF extraction preserves selectable text and runs bounded offline OCR on scanned pages', async () => {
  if (!hasVideo || !existsSync('/usr/bin/pdftoppm') || !existsSync('/usr/bin/tesseract')) return;
  const { stdout: jpeg } = await execute(ffmpeg, ['-nostdin', '-v', 'error', '-f', 'lavfi', '-i', 'color=c=white:s=680x240',
    '-vf', 'drawtext=fontfile=/usr/share/fonts/truetype/dejavu/DejaVuSans.ttf:text=Scanned homework page:x=40:y=80:fontsize=42:fontcolor=black',
    '-frames:v', '1', '-threads', '1', '-f', 'image2pipe', '-c:v', 'mjpeg', 'pipe:1'], { encoding: 'buffer', timeout: 5000 });
  const fixture = syntheticPdf({ scans: { jpeg, width: 680, height: 240, count: 3 } });
  if (pdfCheckerAvailable()) assert.equal(await inspectPdf(fixture), 'accepted');
  const result = await analyzeMedia('pdf', fixture);
  assert.equal(result.state, 'ready');
  assert.equal(result.method, 'pdf_ocr');
  assert.match(result.text, /Synthetic StickOS PDF/);
  assert.equal([...result.text.matchAll(/Scanned\s+homework\s+page/gi)].length, 2);
  assert.deepEqual(result.pdfOcr, { pages: [{ page: 2, state: 'ready' }, { page: 3, state: 'ready' }], unattempted: 1 });
  const longFixture = syntheticPdf({ scans: { jpeg, width: 680, height: 240, count: 31 } });
  const distantPage = await analyzeMedia('pdf', longFixture, undefined, { pdfPage: { number: 32, mode: 'text' } });
  assert.equal(distantPage.method, 'pdf_ocr');
  assert.match(distantPage.text, /Scanned\s+homework\s+page/i);
  assert.doesNotMatch(distantPage.text, /Synthetic StickOS PDF/);
  assert.equal(distantPage.pageImage, undefined);
  const both = await analyzeMedia('pdf', fixture, undefined, { pdfPage: { number: 4, mode: 'both' } });
  assert.equal(both.pageRenderState, 'ready');
  assert.match(both.text, /Scanned\s+homework\s+page/i);
  assert.ok(both.pageImage.length > 0 && both.pageImage.length <= 768 * 1024);
});

test('optional local speech recognizes a locally synthesized voice without a remote model API', async () => {
  if (!speechAvailable()) {
    assert.equal((await analyzeMedia('speech', Buffer.from('fixture'), undefined, { audioMime: 'audio/wav' })).state, 'unavailable');
    return;
  }
  const { stdout: silence } = await execute(ffmpeg, ['-nostdin', '-v', 'error', '-f', 'lavfi',
    '-i', 'anullsrc=r=16000:cl=mono', '-t', '46', '-f', 'wav', 'pipe:1'],
  { encoding: 'buffer', timeout: 5000, maxBuffer: 2 * 1024 * 1024 });
  const blank = await analyzeMedia('speech', silence, undefined, { audioMime: 'audio/wav' });
  assert.equal(blank.state, 'no_text');
  assert.equal(blank.text, '');
  assert.equal(blank.truncated, true);
  const { stdout: wav } = await execute(ffmpeg, ['-nostdin', '-v', 'error', '-f', 'lavfi',
    '-i', 'flite=text=Please bring your homework tomorrow:voice=slt', '-ar', '16000', '-ac', '1', '-f', 'wav', 'pipe:1'],
  { encoding: 'buffer', timeout: 5000 });
  const result = await analyzeMedia('speech', wav, undefined, { audioMime: 'audio/wav' });
  assert.equal(result.state, 'ready');
  assert.match(result.text, /homework|tomorrow/i);
});

test('speech worker passes the requested language, distinguishes silent recognition and reports CPU limits', async () => {
  if (!hasVideo) return;
  const fixture = await mkdtemp(join(tmpdir(), 'stickos-speech-worker-'));
  try {
    const wav = await readFile(new URL('../ops/wechat-media-sample.wav', import.meta.url));
    const worker = fileURLToPath(new URL('../ops/wechat-media-analysis.py', import.meta.url));
    const engine = join(fixture, 'recognizer');
    const model = join(fixture, 'model');
    await writeFile(model, '', { mode: 0o600 });
    async function recognize(script, flags = []) {
      await writeFile(engine, '#!/bin/sh\n' + script + '\n', { mode: 0o700 });
      const stdout = await new Promise((resolve, reject) => {
        const child = execFile('/usr/bin/python3', ['-I', '-S', '-B', worker, 'speech', engine, model, 'wav', ...flags],
          { timeout: 5000 }, (error, output) => error ? reject(error) : resolve(output));
        child.stdin?.on('error', reject);
        child.stdin?.end(wav);
      });
      return JSON.parse(stdout);
    }
    assert.equal((await recognize("printf '%s\\n' '[BLANK_AUDIO]'")).state, 'no_text');
    const readLanguage = 'test "$5" = -l && printf "%s\\n" "$6"';
    assert.equal((await recognize(readLanguage)).text, 'auto');
    assert.equal((await recognize(readLanguage, ['--language', 'zh'])).text, 'zh');
    assert.deepEqual(await recognize(readLanguage, ['--language', 'invalid']), { state: 'unsafe_or_invalid' });
    assert.deepEqual(await recognize('kill -XCPU "$$"'), { state: 'timed_out' });
  } finally { await rm(fixture, { recursive: true, force: true }); }
});

test('short repeated SenseVoice fragments require review and preserve the alternative as uncertain', async () => {
  assert.equal(shortRepeatedSpeechFragment({ method: 'sensevoice', text: ' Ｏ O。' }), 'OO');
  assert.equal(shortRepeatedSpeechFragment({ method: 'whisper', text: 'OO' }), undefined);
  assert.equal(shortRepeatedSpeechFragment({ method: 'sensevoice', text: '好的。' }), undefined);
  assert.equal(shortRepeatedSpeechFragment({ method: 'sensevoice', text: 'OK' }), undefined);
  if (!speechAvailable('zh')) return;
  const bytes = await readFile(new URL('../ops/wechat-media-sample-zh.wav', import.meta.url));
  const calls = [];
  const work = async (args) => {
    calls.push(args);
    return calls.length === 1 ? { state: 'ready', method: 'sensevoice', text: 'OO', truncated: false,
      segment: { startSeconds: 0, durationSeconds: 2, nextStartSeconds: null } }
      : { state: 'ready', method: 'whisper', text: '合成候选。' };
  };
  const result = await analyzeMedia('speech', bytes, undefined, { work, speechLanguage: 'zh', audioMime: 'audio/wav' });
  assert.equal(result.state, 'uncertain');
  assert.equal(result.text, undefined);
  assert.equal(result.review.original.text, 'OO');
  if (speechAvailable('auto')) {
    assert.equal(calls.length, 2);
    assert.deepEqual(calls[1].slice(-2), ['--language', 'zh']);
    assert.deepEqual(result.review.alternative, { method: 'whisper', text: '合成候选。' });
  }
});

test('the installed Mandarin profile can read a long voice clip within the local analysis budget', async () => {
  if (!hasVideo || !existsSync(new URL('../runtime/sensevoice/model.int8.onnx', import.meta.url))) return;
  const input = fileURLToPath(new URL('../ops/wechat-media-sample-zh.wav', import.meta.url));
  const { stdout: audio } = await execute(ffmpeg, ['-nostdin', '-v', 'error', '-stream_loop', '-1', '-i', input,
    '-t', '46', '-ar', '16000', '-ac', '1', '-f', 'wav', 'pipe:1'],
  { encoding: 'buffer', timeout: 5000, maxBuffer: 2 * 1024 * 1024 });
  const result = await analyzeMedia('speech', audio, undefined, { audioMime: 'audio/wav', speechLanguage: 'zh' });
  assert.equal(result.state, 'ready');
  assert.equal(result.method, 'sensevoice');
  assert.equal(result.truncated, true);
  assert.match(result.text, /蓝色文件夹.*二楼办公室/);
});
