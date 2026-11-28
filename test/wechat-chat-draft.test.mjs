import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';
import test from 'node:test';
import { runInNewContext } from 'node:vm';

const html = await readFile(new URL('../ops/wechat-chat-draft.html', import.meta.url), 'utf8');
const blob = (await readFile(new URL('../ops/wechat-chat-draft-sample.pdf', import.meta.url))).toString('base64');
const image = (await readFile(new URL('../ops/wechat-media-sample.png', import.meta.url))).toString('base64');
const officeImage = (await readFile(new URL('./fixtures/chat-draft.jpg', import.meta.url))).toString('base64');
const originalContextFiles = await Promise.all([
  ['wechat-context-sample.docx', 'application/vnd.openxmlformats-officedocument.wordprocessingml.document'],
  ['wechat-context-sample.xlsx', 'application/vnd.openxmlformats-officedocument.spreadsheetml.sheet'],
  ['wechat-context-sample.wav', 'audio/wav'], ['wechat-chat-draft-sample.pdf', 'application/pdf'],
].map(async ([filename, mimeType]) => ({ filename, mimeType,
  base64: (await readFile(new URL('../ops/' + filename, import.meta.url))).toString('base64'),
})));
const pdfUri = 'stickos://synthetic/chat-draft/stickos-draft-sample.pdf';
const origin = 'https://chatgpt.test';

function view(schedule = () => 1) {
  const posted = [];
  const listeners = new Map();
  const buttons = new Map();
  const status = { textContent: '' };
  const parent = { postMessage: (message, targetOrigin) => posted.push({ message: JSON.parse(JSON.stringify(message)), targetOrigin }) };
  const window = { parent, addEventListener: (name, listener) => listeners.set(name, listener) };
  const document = { getElementById(id) {
    if (id === 'status') return status;
    const button = { disabled: true, addEventListener: (name, action) => { if (name === 'click') button.click = action; } };
    buttons.set(id, button);
    return button;
  } };
  runInNewContext(/<script>([\s\S]*?)<\/script>/.exec(html)[1], { document, window, URL, setTimeout: schedule, clearTimeout() {} });
  const emit = (data, event = {}) => listeners.get('message')({ origin, source: parent, data: { jsonrpc: '2.0', ...data }, ...event });
  const resolve = async (id, result) => { emit({ id, result }); await Promise.resolve(); await Promise.resolve(); };
  const offerPdf = (file = blob, event) => emit({ method: 'ui/notifications/tool-result', params: {
    structuredContent: { synthetic: true, mimeType: 'application/pdf' }, _meta: { syntheticPdf: file },
  } }, event);
  return { posted, buttons, status, emit, resolve, offerPdf };
}

const offerOriginalContext = (ui, files = originalContextFiles) => ui.emit({ method: 'ui/notifications/tool-result', params: {
  structuredContent: { synthetic: true, originalContext: true }, _meta: { files },
} });

test('the original context sample sends unchanged embedded resources only on a trusted click', async () => {
  const ui = view();
  await ui.resolve(1, { hostCapabilities: { updateModelContext: { resource: {}, text: {} } } });
  offerOriginalContext(ui);
  assert.equal(ui.buttons.get('attach').disabled, false);
  assert.equal(ui.buttons.get('send-now').hidden, true);
  assert.equal(ui.buttons.get('link').hidden, true);
  ui.buttons.get('attach').click({ isTrusted: false });
  assert.equal(ui.posted.length, 2);
  ui.buttons.get('attach').click({ isTrusted: true });
  const { message, targetOrigin } = ui.posted.at(-1);
  assert.equal(targetOrigin, origin);
  assert.equal(message.method, 'ui/update-model-context');
  assert.equal(message.params.content[0].type, 'text');
  assert.deepEqual(message.params.content.slice(1), originalContextFiles.map(file => ({ type: 'resource', resource: {
    uri: 'stickos://synthetic/chat-draft/' + file.filename, mimeType: file.mimeType, blob: file.base64,
  } })));
  assert.ok(!ui.posted.some(entry => entry.message.method === 'ui/message'));
  await ui.resolve(message.id, { _meta: { 'openai/modelContext': { updateId: 'synthetic-context' } } });
  assert.match(ui.status.textContent, /上下文请求已接收/);
  assert.equal(ui.buttons.get('attach').disabled, true);
});

test('plain message hosts and invalid context sample files cannot submit original bytes', async () => {
  const unsupported = view();
  await unsupported.resolve(1, { hostCapabilities: { experimental: { 'openai/message': {} }, updateModelContext: { text: {} } } });
  offerOriginalContext(unsupported);
  unsupported.buttons.get('attach').click({ isTrusted: true });
  assert.match(unsupported.status.textContent, /未开放资源上下文/);
  assert.equal(unsupported.posted.length, 2);

  const invalid = view();
  await invalid.resolve(1, { hostCapabilities: { updateModelContext: { resource: {} } } });
  offerOriginalContext(invalid, [{ ...originalContextFiles[0], filename: '/wrong.docx' }, ...originalContextFiles.slice(1)]);
  invalid.buttons.get('attach').click({ isTrusted: true });
  assert.equal(invalid.buttons.get('attach').disabled, true);
  assert.equal(invalid.posted.length, 2);
});

test('text-only original offers request exact sample bytes privately before submitting context', async () => {
  const ui = view();
  await ui.resolve(1, { hostCapabilities: { experimental: { 'openai/modelContext': {} } } });
  ui.emit({ method: 'ui/notifications/tool-result', params: { content: [{ type: 'text',
    text: JSON.stringify({ synthetic: true, originalContext: true, viaAppTool: true }),
  }] } });
  assert.equal(ui.buttons.get('attach').disabled, false);
  assert.equal(ui.posted.length, 2);
  ui.buttons.get('attach').click({ isTrusted: true });
  assert.deepEqual(ui.posted.at(-1).message.params, { name: 'wechat_test_chat_attachment',
    arguments: { kind: 'original-context', viaAppTool: false } });
  assert.equal(ui.posted.at(-1).message.method, 'tools/call');
  await ui.resolve(2, { structuredContent: { synthetic: true, originalContext: true }, _meta: { files: originalContextFiles } });
  const update = ui.posted.at(-1).message;
  assert.equal(update.method, 'ui/update-model-context');
  assert.deepEqual(update.params.content.slice(1).map(part => part.resource.blob), originalContextFiles.map(file => file.base64));
  await ui.resolve(update.id, {});
  assert.equal(ui.buttons.get('attach').disabled, true);
});

test('owner-approved Word originals are sent to model context after one private claim', async () => {
  const ui = view();
  const [word] = originalContextFiles;
  await ui.resolve(1, { hostCapabilities: { updateModelContext: { resource: {}, text: {} } } });
  const ticket = 'abcdefghijklmnopqrstuvwx';
  ui.emit({ method: 'ui/notifications/tool-result', params: {
    structuredContent: { state: 'awaiting_approval', mimeType: word.mimeType, delivery: 'model_context' },
    _meta: { ticket, approvalUrl: 'https://stickos.test/wechat/manage?download=' + ticket, filename: word.filename },
  } });
  const attach = ui.buttons.get('attach');
  assert.equal(attach.disabled, false);
  assert.equal(ui.buttons.get('send-now').hidden, true);
  attach.click({ isTrusted: false });
  assert.equal(ui.posted.length, 2);
  attach.click({ isTrusted: true });
  assert.deepEqual(ui.posted.at(-1).message.params, { name: 'wechat_claim_chat_attachment', arguments: { ticket } });
  await ui.resolve(2, { isError: true, structuredContent: { error: 'owner_confirmation_required' } });
  assert.match(ui.status.textContent, /请先在管理页批准/);
  assert.ok(!ui.posted.some(item => item.message.method === 'ui/update-model-context'));

  attach.click({ isTrusted: true });
  await ui.resolve(3, { structuredContent: { state: 'ready', mimeType: word.mimeType, delivery: 'model_context' }, _meta: { files: [word] } });
  const update = ui.posted.at(-1).message;
  assert.equal(update.method, 'ui/update-model-context');
  assert.deepEqual(update.params.content[1], { type: 'resource', resource: {
    uri: 'stickos://wechat/chat-draft/1/' + word.filename, mimeType: word.mimeType, blob: word.base64,
  } });
  await ui.resolve(update.id, {});
  assert.match(ui.status.textContent, /发送下一条消息/);
  assert.equal(attach.disabled, true);
  assert.ok(!ui.posted.some(item => item.message.method === 'ui/message'));
});

test('a mixed context claim sends pictures only in the message after the documents are accepted', async () => {
  const ui = view();
  await ui.resolve(1, { hostCapabilities: { experimental: { 'openai/message': {}, 'openai/modelContext': {} } } });
  const ticket = 'abcdefghijklmnopqrstuvwx';
  const [word, excel] = originalContextFiles;
  ui.emit({ method: 'ui/notifications/tool-result', params: {
    structuredContent: { synthetic: true, fileCount: 3, delivery: 'model_context', includesImages: true },
    _meta: { fixtureTicket: ticket },
  } });
  ui.buttons.get('send-now').click({ isTrusted: true });
  assert.equal(ui.posted.at(-1).message.method, 'tools/call');
  await ui.resolve(2, { structuredContent: { state: 'ready', fileCount: 3, delivery: 'model_context', includesImages: true },
    _meta: { files: [word, excel, { filename: 'sample.png', mimeType: 'image/png', base64: image }] } });
  const update = ui.posted.at(-1).message;
  assert.equal(update.method, 'ui/update-model-context');
  assert.deepEqual(update.params.content.slice(1).map(item => item.resource.blob), [word.base64, excel.base64]);
  assert.ok(!ui.posted.some(item => item.message.method === 'ui/message'));
  await ui.resolve(update.id, {});
  const message = ui.posted.at(-1).message;
  assert.equal(message.method, 'ui/message');
  assert.deepEqual(message.params._meta['openai/message'], { target: 'active', send: true });
  assert.deepEqual(message.params.content[1], { type: 'image', mimeType: 'image/png', data: image });
  await ui.resolve(message.id, {});
  assert.match(ui.status.textContent, /发送请求已提交/);
});

test('a closed attachment card cannot submit private bytes from a late claim', async () => {
  const ui = view();
  await ui.resolve(1, { hostCapabilities: { experimental: { 'openai/modelContext': {} } } });
  const [word] = originalContextFiles;
  const ticket = 'abcdefghijklmnopqrstuvwx';
  ui.emit({ method: 'ui/notifications/tool-result', params: {
    structuredContent: { state: 'awaiting_approval', mimeType: word.mimeType, delivery: 'model_context' },
    _meta: { ticket, approvalUrl: 'https://stickos.test/wechat/manage?download=' + ticket },
  } });
  ui.buttons.get('attach').click({ isTrusted: true });
  ui.emit({ id: 51, method: 'ui/resource-teardown' });
  await ui.resolve(2, { structuredContent: { state: 'ready', mimeType: word.mimeType, delivery: 'model_context' }, _meta: { files: [word] } });
  assert.ok(!ui.posted.some(item => item.message.method === 'ui/update-model-context' || item.message.method === 'ui/message'));
});

test('approved speech contributes text and failure status alongside document and image attachments', async () => {
  const ui = view();
  await ui.resolve(1, { hostCapabilities: { experimental: { 'openai/message': {}, 'openai/modelContext': {} } } });
  const ticket = 'abcdefghijklmnopqrstuvwx';
  const [word] = originalContextFiles;
  const context = { fileCount: 4, delivery: 'model_context', includesImages: true, transcriptCount: 2 };
  ui.emit({ method: 'ui/notifications/tool-result', params: {
    structuredContent: { state: 'awaiting_approval', ...context },
    _meta: { ticket, approvalUrl: 'https://stickos.test/wechat/manage?download=' + ticket },
  } });
  ui.buttons.get('send-now').click({ isTrusted: false });
  assert.equal(ui.posted.length, 2);
  ui.buttons.get('send-now').click({ isTrusted: true });
  assert.equal(ui.posted.at(-1).message.method, 'tools/call');
  await ui.resolve(2, { structuredContent: { state: 'ready', ...context }, _meta: { files: [
    word, { filename: 'sample.png', mimeType: 'image/png', base64: image },
    { filename: 'notice.wav', mimeType: 'audio/wav', transcript: { state: 'ready', text: '第二节到合成教室。',
      segment: { startSeconds: 45, durationSeconds: 45, nextStartSeconds: 90 }, truncated: true } },
    { filename: 'other.flac', mimeType: 'audio/flac', transcript: { state: 'timed_out' } },
  ] } });
  const update = ui.posted.at(-1).message;
  assert.equal(update.method, 'ui/update-model-context');
  assert.deepEqual(update.params.content.map(block => block.type), ['text', 'resource', 'text', 'text']);
  assert.equal(update.params.content[1].resource.blob, word.base64);
  assert.match(update.params.content[2].text, /起点 45 秒.*第 90 秒.*截断[\s\S]*第二节到合成教室/);
  assert.match(update.params.content[3].text, /未读到语音内容.*转录超时/);
  assert.doesNotMatch(JSON.stringify(update), /audio\/wav|audio\/flac/);
  await ui.resolve(update.id, {});
  const message = ui.posted.at(-1).message;
  assert.equal(message.method, 'ui/message');
  assert.deepEqual(message.params.content.map(block => block.type), ['text', 'image']);
  assert.equal(message.params.content[1].data, image);
  await ui.resolve(message.id, {});
  assert.match(ui.status.textContent, /发送请求已提交/);
});

test('the audio card refuses raw audio wrongly bundled with a transcript', async () => {
  const ui = view();
  await ui.resolve(1, { hostCapabilities: { experimental: { 'openai/modelContext': {} } } });
  const ticket = 'abcdefghijklmnopqrstuvwx';
  const context = { mimeType: 'audio/wav', delivery: 'model_context', transcriptCount: 1 };
  ui.emit({ method: 'ui/notifications/tool-result', params: { structuredContent: { state: 'awaiting_approval', ...context },
    _meta: { ticket, approvalUrl: 'https://stickos.test/wechat/manage?download=' + ticket } } });
  ui.buttons.get('attach').click({ isTrusted: true });
  await ui.resolve(2, { structuredContent: { state: 'ready', ...context }, _meta: { files: [{ ...originalContextFiles[2],
    transcript: { state: 'ready', text: '合成语音' } }] } });
  assert.ok(!ui.posted.some(item => item.message.method === 'ui/update-model-context' || item.message.method === 'ui/message'));
});

test('the video card adds captions and timestamped JPEGs without submitting the MP4', async () => {
  const ui = view();
  const capabilities = { experimental: { 'openai/message': {}, 'openai/modelContext': {} } };
  const context = { mimeType: 'video/mp4', delivery: 'model_context', videoPreview: true };
  const ticket = 'abcdefghijklmnopqrstuvwx';
  const video = { state: 'ready', durationSeconds: 60, width: 640, height: 360,
    segment: { startSeconds: 45, endSeconds: 60, nextStartSeconds: null },
    subtitles: { state: 'ready', text: 'HAND IN ON FRIDAY' },
    frames: [45, 52.5].map(atSeconds => ({ atSeconds, base64: officeImage })) };
  const offer = ui => ui.emit({ method: 'ui/notifications/tool-result', params: {
    structuredContent: { synthetic: true, viaAppTool: true, ...context }, _meta: { fixtureTicket: ticket },
  } });
  const claim = (ui, file) => ui.resolve(2, { structuredContent: { state: 'ready', ...context }, _meta: { files: [file] } });
  await ui.resolve(1, { hostCapabilities: capabilities });
  offer(ui);
  ui.buttons.get('send-now').click({ isTrusted: false });
  assert.equal(ui.posted.length, 2);
  ui.buttons.get('send-now').click({ isTrusted: true });
  assert.equal(ui.posted.at(-1).message.params.arguments.ticket, ticket);
  await claim(ui, { filename: 'notice.mp4', mimeType: 'video/mp4', video });
  const update = ui.posted.at(-1).message;
  assert.equal(update.method, 'ui/update-model-context');
  assert.deepEqual(update.params.content.map(block => block.type), ['text', 'text']);
  assert.match(update.params.content[1].text, /60 秒.*640 × 360.*第 45、52.5 秒.*末尾[\s\S]*HAND IN ON FRIDAY/);
  assert.ok(!ui.posted.some(entry => entry.message.method === 'ui/message'));
  await ui.resolve(update.id, {});
  const message = ui.posted.at(-1).message;
  assert.equal(message.method, 'ui/message');
  assert.deepEqual(message.params.content.slice(1).map(block => [block.type, block.mimeType, block.data, block._meta['openai/title']]),
    [45, 52.5].map(seconds => ['image', 'image/jpeg', officeImage, `视频第 ${seconds} 秒画面`]));
  assert.doesNotMatch(JSON.stringify({ update, message }), /video\/mp4/);

  const malformed = view();
  await malformed.resolve(1, { hostCapabilities: capabilities });
  offer(malformed);
  malformed.buttons.get('send-now').click({ isTrusted: true });
  await claim(malformed, { filename: 'notice.mp4', mimeType: 'video/mp4', base64: 'AAAAHGZ0eXBpc29t', video });
  assert.ok(!malformed.posted.some(entry => ['ui/update-model-context', 'ui/message'].includes(entry.message.method)));
});

test('the sticker card submits ordered frame images and timing only after a trusted click', async () => {
  const ui = view();
  const capabilities = { experimental: { 'openai/message': {}, 'openai/modelContext': {} } };
  const context = { mimeType: 'image/gif', delivery: 'model_context', stickerPreviewCount: 1 };
  const ticket = 'abcdefghijklmnopqrstuvwx';
  const frames = [{ frameNumber: 1, atMilliseconds: 0, durationMilliseconds: 220, base64: officeImage },
    { frameNumber: 2, atMilliseconds: 220, durationMilliseconds: 530, base64: officeImage },
    { frameNumber: 3, atMilliseconds: 750, durationMilliseconds: 700, base64: officeImage }];
  const file = { filename: 'sample.gif', mimeType: 'image/gif', sticker: { frameCount: 3, durationMilliseconds: 1450, frames } };
  const offer = ui => ui.emit({ method: 'ui/notifications/tool-result', params: {
    structuredContent: { synthetic: true, viaAppTool: true, ...context }, _meta: { fixtureTicket: ticket },
  } });
  const claim = (ui, value) => ui.resolve(2, { structuredContent: { state: 'ready', ...context }, _meta: { files: [value] } });
  await ui.resolve(1, { hostCapabilities: capabilities });
  offer(ui);
  ui.buttons.get('send-now').click({ isTrusted: false });
  assert.equal(ui.posted.length, 2);
  ui.buttons.get('send-now').click({ isTrusted: true });
  assert.equal(ui.posted.at(-1).message.params.arguments.ticket, ticket);
  await claim(ui, file);
  const update = ui.posted.at(-1).message;
  assert.equal(update.method, 'ui/update-model-context');
  assert.match(update.params.content[1].text, /第 1 帧从 0 毫秒.*第 2 帧从 220 毫秒.*第 3 帧从 750 毫秒/);
  await ui.resolve(update.id, {});
  const message = ui.posted.at(-1).message;
  assert.equal(message.method, 'ui/message');
  assert.deepEqual(message.params.content.slice(1).map(block => [block.type, block.mimeType, block.data]),
    frames.map(() => ['image', 'image/jpeg', officeImage]));
  assert.doesNotMatch(JSON.stringify({ update, message }), /image\/gif/);

  const outOfOrder = view();
  await outOfOrder.resolve(1, { hostCapabilities: capabilities });
  offer(outOfOrder);
  outOfOrder.buttons.get('send-now').click({ isTrusted: true });
  await claim(outOfOrder, { ...file, sticker: { ...file.sticker, frames: [...frames].reverse() } });
  assert.ok(!outOfOrder.posted.some(entry => ['ui/update-model-context', 'ui/message'].includes(entry.message.method)));
});

test('the WXGF card delivers a labeled static image in the active chat', async () => {
  const capabilities = { experimental: { 'openai/message': {}, 'openai/modelContext': {} } };
  const context = { mimeType: 'image/jpeg', delivery: 'model_context', includesImages: true, nativePreviewCount: 1 };
  const ticket = 'abcdefghijklmnopqrstuvwx';
  const file = { filename: 'static-preview.jpg', mimeType: 'image/jpeg', visualSource: 'native_preview', base64: officeImage };
  const pending = async () => {
    const ui = view();
    await ui.resolve(1, { hostCapabilities: capabilities });
    ui.emit({ method: 'ui/notifications/tool-result', params: {
      structuredContent: { synthetic: true, ...context }, _meta: { fixtureTicket: ticket },
    } });
    ui.buttons.get('send-now').click({ isTrusted: true });
    return ui;
  };
  const ui = await pending();
  assert.equal(ui.posted.at(-1).message.params.arguments.ticket, ticket);
  await ui.resolve(2, { structuredContent: { state: 'ready', ...context }, _meta: { files: [file] } });
  const update = ui.posted.at(-1).message;
  assert.equal(update.method, 'ui/update-model-context');
  assert.match(update.params.content[1].text, /WXGF 原生静态预览，单张画面/);
  await ui.resolve(update.id, {});
  const message = ui.posted.at(-1).message;
  assert.equal(message.method, 'ui/message');
  assert.deepEqual(message.params.content.slice(1), [{ type: 'image', mimeType: 'image/jpeg', data: officeImage }]);

  const mismatched = await pending();
  await mismatched.resolve(2, { structuredContent: { state: 'ready', ...context }, _meta: { files: [{ ...file, visualSource: undefined }] } });
  assert.ok(!mismatched.posted.some(entry => ['ui/update-model-context', 'ui/message'].includes(entry.message.method)));
});

test('an approved pending sticker card accepts the resolved format and forwards a labeled picture', async () => {
  const ui = view();
  await ui.resolve(1, { hostCapabilities: { experimental: { 'openai/message': {}, 'openai/modelContext': {} } } });
  const ticket = 'abcdefghijklmnopqrstuvwx';
  const context = { pendingStickerCount: 1, delivery: 'model_context' };
  ui.emit({ method: 'ui/notifications/tool-result', params: {
    structuredContent: { state: 'awaiting_approval', mimeType: 'image/*', downloadCount: 1, ...context },
    _meta: { ticket, approvalUrl: 'https://stickos.test/wechat/manage?download=' + ticket, filename: '微信表情' },
  } });
  ui.buttons.get('send-now').click({ isTrusted: true });
  assert.equal(ui.posted.at(-1).message.params.arguments.ticket, ticket);
  await ui.resolve(2, { structuredContent: { state: 'ready', mimeType: 'image/jpeg', ...context },
    _meta: { files: [{ filename: 'wechat-sticker.jpg', mimeType: 'image/jpeg', pendingSticker: true, base64: officeImage }] } });
  const update = ui.posted.at(-1).message;
  assert.equal(update.method, 'ui/update-model-context');
  assert.match(update.params.content[1].text, /微信静态表情，单张画面/);
  await ui.resolve(update.id, {});
  const message = ui.posted.at(-1).message;
  assert.equal(message.method, 'ui/message');
  assert.deepEqual(message.params.content.slice(1), [{ type: 'image', mimeType: 'image/jpeg', data: officeImage }]);
});

test('the WebP card delivers a static preview without inventing frame timing', async () => {
  const ui = view();
  const context = { mimeType: 'image/webp', delivery: 'model_context', stickerPreviewCount: 1 };
  await ui.resolve(1, { hostCapabilities: { experimental: { 'openai/message': {}, 'openai/modelContext': {} } } });
  ui.emit({ method: 'ui/notifications/tool-result', params: {
    structuredContent: { synthetic: true, viaAppTool: true, ...context }, _meta: { fixtureTicket: 'abcdefghijklmnopqrstuvwx' },
  } });
  ui.buttons.get('send-now').click({ isTrusted: true });
  await ui.resolve(2, { structuredContent: { state: 'ready', ...context }, _meta: { files: [{
    filename: 'still.webp', mimeType: 'image/webp', sticker: { frameCount: 1, durationMilliseconds: 0,
      frames: [{ frameNumber: 1, atMilliseconds: 0, durationMilliseconds: 0, base64: officeImage }] },
  }] } });
  const update = ui.posted.at(-1).message;
  assert.equal(update.method, 'ui/update-model-context');
  assert.match(update.params.content[1].text, /静态 WebP 的单张画面/);
  await ui.resolve(update.id, {});
  const message = ui.posted.at(-1).message;
  assert.equal(message.method, 'ui/message');
  assert.deepEqual(message.params.content.slice(1).map(block => [block.mimeType, block.data]), [['image/jpeg', officeImage]]);
});

test('the PDF page card adds only selected JPEGs and reports a failed page or continuation', async () => {
  const capabilities = { experimental: { 'openai/message': {}, 'openai/modelContext': {} } };
  const context = { mimeType: 'application/pdf', delivery: 'model_context', pdfPagePreview: true };
  const ticket = 'abcdefghijklmnopqrstuvwx';
  const offer = ui => ui.emit({ method: 'ui/notifications/tool-result', params: {
    structuredContent: { state: 'awaiting_approval', ...context },
    _meta: { ticket, approvalUrl: 'https://stickos.test/wechat/manage?download=' + ticket },
  } });
  const pdfPreview = { pageCount: 4, first: 2, nextPage: 4,
    pages: [{ number: 2, state: 'ready', base64: officeImage }, { number: 3, state: 'timed_out' }] };
  const file = { filename: 'fixture.pdf', mimeType: 'application/pdf', pdfPreview };
  const receipt = file => ({ structuredContent: { state: 'ready', ...context }, _meta: { files: [file] } });

  const ui = view();
  await ui.resolve(1, { hostCapabilities: capabilities });
  offer(ui);
  ui.buttons.get('send-now').click({ isTrusted: true });
  await ui.resolve(2, { structuredContent: { error: 'owner_confirmation_required' }, isError: true });
  assert.match(ui.status.textContent, /请先在管理页批准/);
  ui.buttons.get('send-now').click({ isTrusted: true });
  assert.equal(ui.posted.at(-1).message.params.arguments.ticket, ticket);
  await ui.resolve(3, receipt(file));
  const update = ui.posted.at(-1).message;
  assert.equal(update.method, 'ui/update-model-context');
  assert.deepEqual(update.params.content.map(block => block.type), ['text', 'text']);
  assert.match(update.params.content[1].text, /共 4 页.*第 2 至 3 页.*第 3 页本机页面渲染超时.*第 4 页继续/);
  await ui.resolve(update.id, {});
  const message = ui.posted.at(-1).message;
  assert.equal(message.method, 'ui/message');
  assert.deepEqual(message.params.content.slice(1), [{ type: 'image', mimeType: 'image/jpeg', data: officeImage,
    _meta: { 'openai/title': 'PDF 第 2 页' } }]);

  for (const tampered of [{ ...file, base64: blob }, { ...file, pdfPreview: { ...pdfPreview,
    pages: [{ number: 1, state: 'ready', base64: officeImage }, pdfPreview.pages[1]] } }]) {
    const invalid = view();
    await invalid.resolve(1, { hostCapabilities: capabilities });
    offer(invalid);
    invalid.buttons.get('send-now').click({ isTrusted: true });
    await invalid.resolve(2, receipt(tampered));
    assert.ok(!invalid.posted.some(entry => ['ui/update-model-context', 'ui/message'].includes(entry.message.method)));
  }
});

test('an uncached original image waits on the same card and only delivers the verified image format', async () => {
  const waits = [];
  const ui = view((resume, milliseconds) => {
    if (milliseconds === 1200) waits.push(resume);
    return 1;
  });
  await ui.resolve(1, { hostCapabilities: { experimental: { 'openai/message': {} }, openLinks: {} } });
  const ticket = 'abcdefghijklmnopqrstuvwx';
  ui.emit({ method: 'ui/notifications/tool-result', params: {
    structuredContent: { state: 'awaiting_approval', downloadCount: 1, mimeType: 'image/*' },
    _meta: { ticket, approvalUrl: 'https://stickos.test/wechat/manage?download=' + ticket, filename: '微信原图' },
  } });
  assert.equal(ui.buttons.get('approval').textContent, '批准下载和分享');
  const attach = ui.buttons.get('attach');
  attach.click({ isTrusted: true });
  await ui.resolve(ui.posted.at(-1).message.id, { isError: true, structuredContent: { error: 'media_download_login_required' } });
  assert.match(ui.status.textContent, /微信尚未恢复连接/);
  assert.equal(attach.disabled, false);
  assert.ok(!ui.posted.some(item => item.message.method === 'ui/message'));
  attach.click({ isTrusted: true });
  await ui.resolve(ui.posted.at(-1).message.id, { isError: true, structuredContent: { error: 'media_download_rate_limited',
    retryAt: '2026-11-28T02:15:26Z' } });
  assert.match(ui.status.textContent, /下载次数上限。\d{2}:\d{2}:26 后可用同一张卡片继续/);
  assert.equal(attach.disabled, false);
  assert.equal(waits.length, 0);
  attach.click({ isTrusted: true });
  await ui.resolve(ui.posted.at(-1).message.id, { structuredContent: { state: 'downloading', pendingCount: 1 } });
  assert.equal(waits.length, 1);
  assert.match(ui.status.textContent, /微信正在下载/);
  assert.ok(!ui.posted.some(item => item.message.method === 'ui/message'));
  waits.shift()();
  await Promise.resolve();
  assert.deepEqual(ui.posted.at(-1).message.params, { name: 'wechat_claim_chat_attachment', arguments: { ticket } });
  await ui.resolve(ui.posted.at(-1).message.id, { structuredContent: { state: 'ready', mimeType: 'image/png' }, _meta: { filename: '原图.png', image } });
  const { message } = ui.posted.at(-1);
  assert.equal(message.method, 'ui/message');
  assert.equal(message.params.content[1].type, 'image');
  assert.equal(message.params.content[1].data, image);
  assert.equal(ui.buttons.get('approval').hidden, true);
  await ui.resolve(message.id, {});
  assert.equal(attach.disabled, true);
});

test('PDF widget adds a draft only after an explicit click in a supported host', async () => {
  const ui = view();
  const [initialize] = ui.posted;
  assert.equal(initialize.message.method, 'ui/initialize');
  await ui.resolve(initialize.message.id, { hostCapabilities: { experimental: { 'openai/message': {} } } });
  assert.equal(ui.buttons.get('attach').disabled, true);
  ui.offerPdf(blob, { source: {} });
  ui.offerPdf(blob, { origin: 'https://unrelated.test' });
  assert.equal(ui.buttons.get('attach').disabled, true);
  ui.offerPdf();
  assert.equal(ui.buttons.get('attach').disabled, false);
  assert.deepEqual(ui.posted.map(entry => entry.message.method), ['ui/initialize', 'ui/notifications/initialized']);
  ui.buttons.get('attach').click({ isTrusted: false });
  assert.equal(ui.posted.length, 2);

  ui.buttons.get('attach').click({ isTrusted: true });
  ui.buttons.get('link').click({ isTrusted: true });
  const [resourceRequest] = ui.posted.slice(2);
  assert.equal(ui.posted.length, 3);
  assert.equal(resourceRequest.targetOrigin, origin);
  assert.equal(resourceRequest.message.method, 'ui/message');
  assert.deepEqual(resourceRequest.message.params._meta['openai/message'], { target: 'active', send: false });
  assert.deepEqual(resourceRequest.message.params.content[1], { type: 'resource', resource: { uri: pdfUri, mimeType: 'application/pdf', blob } });
  await ui.resolve(resourceRequest.message.id, {});
  assert.match(ui.status.textContent, /查看输入框/);

  ui.buttons.get('link').click({ isTrusted: true });
  const { message: referenceRequest } = ui.posted.at(-1);
  assert.deepEqual(referenceRequest.params.content[1], { type: 'resource_link', uri: pdfUri, name: 'stickos-draft-sample.pdf', mimeType: 'application/pdf' });
  assert.equal(referenceRequest.params._meta['openai/message'].send, false);
  ui.emit({ id: referenceRequest.id, error: { code: -32000, message: 'test rejection' } });
  await new Promise(resolve => setImmediate(resolve));
  assert.match(ui.status.textContent, /未能添加/);
});

test('unsupported draft hosts and invalid inline PDFs cannot send PDF bytes', async () => {
  const unsupported = view();
  await unsupported.resolve(1, { hostCapabilities: { message: { text: {} } } });
  unsupported.offerPdf();
  unsupported.buttons.get('link').click({ isTrusted: true });
  unsupported.buttons.get('send-now').click({ isTrusted: true });
  assert.equal(unsupported.buttons.get('link').disabled, true);
  assert.equal(unsupported.buttons.get('send-now').hidden, true);
  assert.equal(unsupported.posted.length, 2);

  const supported = view();
  await supported.resolve(1, { hostCapabilities: { experimental: { 'openai/message': {} } } });
  supported.offerPdf('unexpected file contents');
  assert.equal(supported.buttons.get('attach').disabled, true);
  assert.equal(supported.buttons.get('send-now').disabled, true);
  supported.buttons.get('attach').click({ isTrusted: true });
  supported.buttons.get('send-now').click({ isTrusted: true });
  assert.equal(supported.posted.length, 2);
});

test('real PDF draft card waits for portal approval and keeps transfer separate from sending', async () => {
  const ui = view();
  await ui.resolve(1, { hostCapabilities: { experimental: { 'openai/message': {} }, openLinks: {} } });
  const ticket = 'abcdefghijklmnopqrstuvwx';
  const approvalUrl = 'https://stickos.test/wechat/manage?download=' + ticket;
  ui.emit({ method: 'ui/notifications/tool-result', params: { structuredContent: { state: 'awaiting_approval', mimeType: 'application/pdf' },
    _meta: { approvalUrl, ticket, filename: '数学讲义.pdf' } } });
  assert.equal(ui.buttons.get('approval').href, approvalUrl);
  assert.equal(ui.buttons.get('link').hidden, true);
  assert.equal(ui.posted.length, 2);
  ui.buttons.get('approval').click({ isTrusted: true, preventDefault() {} });
  assert.deepEqual(ui.posted.at(-1).message.params, { url: approvalUrl });
  assert.equal(ui.posted.at(-1).message.method, 'ui/open-link');
  await ui.resolve(2, {});

  ui.buttons.get('attach').click({ isTrusted: true });
  assert.deepEqual(ui.posted.at(-1).message, { jsonrpc: '2.0', id: 3, method: 'tools/call',
    params: { name: 'wechat_claim_chat_attachment', arguments: { ticket } } });
  const denied = { isError: true, structuredContent: { error: 'owner_confirmation_required' } };
  ui.emit({ method: 'ui/notifications/tool-result', params: denied });
  await ui.resolve(3, denied);
  assert.match(ui.status.textContent, /请先在管理页批准/);
  assert.equal(ui.buttons.get('attach').disabled, false);
  assert.ok(!ui.posted.some(({ message }) => message.method === 'ui/message'));

  ui.buttons.get('attach').click({ isTrusted: true });
  assert.equal(ui.posted.at(-1).message.method, 'tools/call');
  await ui.resolve(4, { structuredContent: { state: 'ready', mimeType: 'application/pdf' }, _meta: { filename: '数学讲义.pdf', pdf: blob } });
  const { message } = ui.posted.at(-1);
  assert.equal(message.method, 'ui/message');
  assert.deepEqual(message.params._meta['openai/message'], { target: 'active', send: false });
  assert.deepEqual(message.params.content[1], { type: 'resource', resource: {
    uri: 'stickos://wechat/chat-draft/' + encodeURIComponent('数学讲义.pdf'), mimeType: 'application/pdf', blob,
  } });
  assert.equal(ui.buttons.get('approval').hidden, true);
  assert.equal(ui.buttons.get('attach').disabled, true);
});

test('synthetic transport probe retrieves bytes from an app tool only when clicked', async () => {
  const ui = view();
  await ui.resolve(1, { hostCapabilities: { experimental: { 'openai/message': {} } } });
  ui.emit({ method: 'ui/notifications/tool-result', params: { structuredContent: { synthetic: true, mimeType: 'application/pdf', viaAppTool: true } } });
  assert.equal(ui.buttons.get('attach').disabled, false);
  assert.equal(ui.posted.length, 2);
  ui.buttons.get('attach').click({ isTrusted: true });
  assert.equal(ui.posted.at(-1).message.method, 'tools/call');
  assert.deepEqual(ui.posted.at(-1).message.params, { name: 'wechat_test_chat_attachment', arguments: { viaAppTool: false } });
  await ui.resolve(2, { structuredContent: { synthetic: true, mimeType: 'application/pdf' }, _meta: { syntheticPdf: blob } });
  assert.equal(ui.posted.at(-1).message.method, 'ui/message');
  assert.equal(ui.posted.at(-1).message.params._meta['openai/message'].send, false);
  assert.equal(ui.posted.at(-1).message.params.content[1].resource.blob, blob);
});

test('the large synthetic image supplies the original bytes to both attachment card actions', async () => {
  const { gunzipSync } = await import('node:zlib');
  const bytes = gunzipSync(await readFile(new URL('../ops/wechat-chat-large-sample.png.gz', import.meta.url)));
  const structuredContent = { synthetic: true, largeImage: true, mimeType: 'image/png' };
  for (const action of ['attach', 'send-now']) {
    const ui = view();
    await ui.resolve(1, { hostCapabilities: { experimental: { 'openai/message': {} } } });
    ui.emit({ method: 'ui/notifications/tool-result', params: { structuredContent: { ...structuredContent, viaAppTool: true } } });
    assert.equal(ui.buttons.get('link').hidden, true);
    ui.buttons.get(action).click({ isTrusted: false });
    assert.equal(ui.posted.length, 2);
    ui.buttons.get(action).click({ isTrusted: true });
    assert.deepEqual(ui.posted.at(-1).message.params, { name: 'wechat_test_chat_attachment',
      arguments: { kind: 'large-image', viaAppTool: false } });
    await ui.resolve(2, { structuredContent, _meta: { syntheticImage: bytes.toString('base64') } });
    const message = ui.posted.at(-1).message;
    assert.equal(message.method, 'ui/message');
    assert.equal(message.params._meta['openai/message'].send, action === 'send-now');
    assert.deepEqual(Buffer.from(message.params.content[1].data, 'base64'), bytes);
    await ui.resolve(message.id, {});
  }
});

test('approved single PNGs cross the exact verified handoff boundary without resizing', async () => {
  const { gunzipSync } = await import('node:zlib');
  const bytes = gunzipSync(await readFile(new URL('../ops/wechat-chat-large-sample.png.gz', import.meta.url)));
  for (const body of [bytes, Buffer.concat([bytes, Buffer.from([0])])]) {
    const ui = view();
    await ui.resolve(1, { hostCapabilities: { experimental: { 'openai/message': {} } } });
    const ticket = 'abcdefghijklmnopqrstuvwx';
    ui.emit({ method: 'ui/notifications/tool-result', params: { structuredContent: { state: 'awaiting_approval', mimeType: 'image/png' },
      _meta: { ticket, approvalUrl: 'https://stickos.test/wechat/manage?download=' + ticket, filename: '通知.png' } } });
    ui.buttons.get('send-now').click({ isTrusted: true });
    assert.equal(ui.posted.at(-1).message.params.name, 'wechat_claim_chat_attachment');
    const image = body.toString('base64');
    await ui.resolve(2, { structuredContent: { state: 'ready', mimeType: 'image/png' }, _meta: { filename: '通知.png', image } });
    const message = ui.posted.at(-1).message;
    if (body === bytes) {
      assert.equal(message.method, 'ui/message');
      assert.deepEqual(message.params.content[1], { type: 'image', mimeType: 'image/png', data: image });
      await ui.resolve(message.id, {});
    } else assert.equal(message.method, 'tools/call');
  }
});

test('image draft card submits original PNG bytes as image content and rejects a different claimed type', async () => {
  const ui = view();
  await ui.resolve(1, { hostCapabilities: { experimental: { 'openai/message': {} } } });
  const ticket = 'abcdefghijklmnopqrstuvwx';
  const approvalUrl = 'https://stickos.test/wechat/manage?download=' + ticket;
  ui.emit({ method: 'ui/notifications/tool-result', params: { structuredContent: { state: 'awaiting_approval', mimeType: 'image/png' },
    _meta: { ticket, approvalUrl, filename: '通知.png' } } });
  ui.buttons.get('attach').click({ isTrusted: true });
  await ui.resolve(2, { structuredContent: { state: 'ready', mimeType: 'image/jpeg' }, _meta: { filename: '通知.jpg', image } });
  assert.match(ui.status.textContent, /未能添加/);
  assert.ok(!ui.posted.some(({ message }) => message.method === 'ui/message'));

  ui.buttons.get('attach').click({ isTrusted: true });
  await ui.resolve(3, { structuredContent: { state: 'ready', mimeType: 'image/png' }, _meta: { filename: '通知.png', image } });
  const { message } = ui.posted.at(-1);
  assert.equal(message.method, 'ui/message');
  assert.deepEqual(message.params._meta['openai/message'], { target: 'active', send: false });
  assert.deepEqual(message.params.content[1], { type: 'image', mimeType: 'image/png', data: image });
});

test('synthetic image card asks for the matching original only after a click', async () => {
  const ui = view();
  await ui.resolve(1, { hostCapabilities: { experimental: { 'openai/message': {} } } });
  ui.emit({ method: 'ui/notifications/tool-result', params: { structuredContent: { synthetic: true, mimeType: 'image/png', viaAppTool: true } } });
  assert.equal(ui.posted.length, 2);
  ui.buttons.get('attach').click({ isTrusted: true });
  assert.deepEqual(ui.posted.at(-1).message.params, { name: 'wechat_test_chat_attachment', arguments: { viaAppTool: false, kind: 'image' } });
  await ui.resolve(2, { structuredContent: { synthetic: true, mimeType: 'image/png' }, _meta: { syntheticImage: image } });
  assert.deepEqual(ui.posted.at(-1).message.params.content[1], { type: 'image', mimeType: 'image/png', data: image });
});

test('batch draft waits for owner approval and adds PDF and image together only after all parts validate', async () => {
  const ui = view();
  await ui.resolve(1, { hostCapabilities: { experimental: { 'openai/message': {} } } });
  const ticket = 'abcdefghijklmnopqrstuvwx';
  const approvalUrl = 'https://stickos.test/wechat/manage?download=' + ticket;
  const files = [{ filename: '通知.pdf', mimeType: 'application/pdf', base64: blob },
    { filename: '板书.png', mimeType: 'image/png', base64: image }];
  ui.emit({ method: 'ui/notifications/tool-result', params: { structuredContent: { state: 'awaiting_approval', fileCount: 2 },
    _meta: { ticket, approvalUrl } } });
  assert.equal(ui.buttons.get('approval').href, approvalUrl);
  assert.equal(ui.buttons.get('link').hidden, true);
  assert.equal(ui.posted.length, 2);
  const click = () => ui.buttons.get('attach').click({ isTrusted: true });
  click();
  assert.deepEqual(ui.posted.at(-1).message.params, { name: 'wechat_claim_chat_attachment', arguments: { ticket } });
  await ui.resolve(2, { isError: true, structuredContent: { error: 'owner_confirmation_required' } });
  assert.match(ui.status.textContent, /请先在管理页批准这批附件/);
  click();
  await ui.resolve(3, { structuredContent: { state: 'ready', fileCount: 2 }, _meta: { files: [files[0], { ...files[1], base64: blob }] } });
  assert.match(ui.status.textContent, /未能添加/);
  assert.ok(!ui.posted.some(({ message }) => message.method === 'ui/message'));
  click();
  await ui.resolve(4, { structuredContent: { state: 'ready', fileCount: 2 }, _meta: { files } });
  const { message } = ui.posted.at(-1);
  assert.equal(message.method, 'ui/message');
  assert.deepEqual(message.params._meta['openai/message'], { target: 'active', send: false });
  assert.deepEqual(message.params.content.slice(1), [{ type: 'resource', resource: { uri: 'stickos://wechat/chat-draft/1/'
    + encodeURIComponent('通知.pdf'), mimeType: 'application/pdf', blob } }, { type: 'image', mimeType: 'image/png', data: image }]);
  assert.equal(ui.buttons.get('attach').disabled, true);
});

test('synthetic mixed draft requests both fixtures with a single app tool call', async () => {
  const ui = view();
  await ui.resolve(1, { hostCapabilities: { experimental: { 'openai/message': {} } } });
  ui.emit({ method: 'ui/notifications/tool-result', params: { structuredContent: { synthetic: true, fileCount: 2, viaAppTool: true } } });
  assert.equal(ui.posted.length, 2);
  ui.buttons.get('attach').click({ isTrusted: true });
  assert.deepEqual(ui.posted.at(-1).message.params, { name: 'wechat_test_chat_attachment', arguments: { kind: 'mixed', viaAppTool: false } });
  await ui.resolve(2, { structuredContent: { synthetic: true, fileCount: 2 }, _meta: { files: [
    { filename: 'stickos-draft-sample.pdf', mimeType: 'application/pdf', base64: blob },
    { filename: 'wechat-media-sample.png', mimeType: 'image/png', base64: image },
  ] } });
  const { message } = ui.posted.at(-1);
  assert.equal(message.method, 'ui/message');
  assert.deepEqual(message.params.content.slice(1), [{ type: 'resource', resource: { uri: pdfUri, mimeType: 'application/pdf', blob } },
    { type: 'image', mimeType: 'image/png', data: image }]);
});

test('synthetic mixed draft can exercise the same private claim tool as owner-approved files', async () => {
  const ui = view();
  await ui.resolve(1, { hostCapabilities: { experimental: { 'openai/message': {} } } });
  const ticket = 'abcdefghijklmnopqrstuvwx';
  ui.emit({ method: 'ui/notifications/tool-result', params: { structuredContent: { synthetic: true, fileCount: 2, viaAppTool: true },
    _meta: { fixtureTicket: ticket } } });
  assert.equal(ui.posted.length, 2);
  ui.buttons.get('attach').click({ isTrusted: true });
  assert.deepEqual(ui.posted.at(-1).message.params, { name: 'wechat_claim_chat_attachment', arguments: { ticket } });
  await ui.resolve(2, { structuredContent: { state: 'ready', fileCount: 2 }, _meta: { files: [
    { filename: 'stickos-draft-sample.pdf', mimeType: 'application/pdf', base64: blob },
    { filename: 'wechat-media-sample.png', mimeType: 'image/png', base64: image },
  ] } });
  const { message } = ui.posted.at(-1);
  assert.equal(message.method, 'ui/message');
  assert.deepEqual(message.params.content.slice(1), [{ type: 'resource', resource: { uri: pdfUri, mimeType: 'application/pdf', blob } },
    { type: 'image', mimeType: 'image/png', data: image }]);
  assert.equal(message.params._meta['openai/message'].send, false);
});

test('direct chat submission requires a user click and an approved claim for the complete batch', async () => {
  const ui = view();
  await ui.resolve(1, { hostCapabilities: { experimental: { 'openai/message': {} } } });
  const ticket = 'abcdefghijklmnopqrstuvwx';
  ui.emit({ method: 'ui/notifications/tool-result', params: { structuredContent: { state: 'awaiting_approval', fileCount: 2 },
    _meta: { ticket, approvalUrl: 'https://stickos.test/wechat/manage?download=' + ticket } } });
  const button = ui.buttons.get('send-now');
  assert.equal(button.hidden, false);
  assert.equal(button.disabled, false);
  button.click({ isTrusted: false });
  assert.equal(ui.posted.length, 2);

  button.click({ isTrusted: true });
  assert.deepEqual(ui.posted.at(-1).message.params, { name: 'wechat_claim_chat_attachment', arguments: { ticket } });
  await ui.resolve(2, { isError: true, structuredContent: { error: 'owner_confirmation_required' } });
  assert.match(ui.status.textContent, /请先在管理页批准/);
  assert.ok(!ui.posted.some(({ message }) => message.method === 'ui/message'));

  button.click({ isTrusted: true });
  await ui.resolve(3, { structuredContent: { state: 'ready', fileCount: 2 }, _meta: { files: [
    { filename: '通知.pdf', mimeType: 'application/pdf', base64: blob },
    { filename: '板书.png', mimeType: 'image/png', base64: image },
  ] } });
  const { message } = ui.posted.at(-1);
  assert.equal(message.method, 'ui/message');
  assert.deepEqual(message.params._meta['openai/message'], { target: 'active', send: true });
  assert.deepEqual(message.params.content.slice(1), [{ type: 'resource', resource: { uri: 'stickos://wechat/chat-draft/1/'
    + encodeURIComponent('通知.pdf'), mimeType: 'application/pdf', blob } }, { type: 'image', mimeType: 'image/png', data: image }]);
  button.click({ isTrusted: true });
  ui.buttons.get('attach').click({ isTrusted: true });
  assert.equal(ui.posted.at(-1).message, message);
  await ui.resolve(message.id, {});
  assert.match(ui.status.textContent, /发送请求已提交/);
  assert.equal(button.disabled, true);
});

test('direct chat submission does not retry when the host fails to confirm delivery', async () => {
  const ui = view();
  await ui.resolve(1, { hostCapabilities: { experimental: { 'openai/message': {} } } });
  ui.offerPdf();
  const button = ui.buttons.get('send-now');
  button.click({ isTrusted: true });
  const { message } = ui.posted.at(-1);
  assert.equal(message.method, 'ui/message');
  await ui.resolve(message.id, { isError: true });
  assert.match(ui.status.textContent, /无法确认是否已发送/);
  assert.equal(button.disabled, true);
  button.click({ isTrusted: true });
  assert.equal(ui.posted.at(-1).message, message);
});

test('Office sample pages send only their JPEG pictures after a user click', async () => {
  for (const count of [1, 2]) {
    const ui = view();
    await ui.resolve(1, { hostCapabilities: { experimental: { 'openai/message': {} } } });
    ui.emit({ method: 'ui/notifications/tool-result', params: {
      structuredContent: { synthetic: true, officeSample: 'xlsx', mimeType: 'image/jpeg', ...(count === 2 ? { fileCount: 2 } : {}) },
      _meta: { files: Array.from({ length: count }, () => ({ mimeType: 'image/jpeg', base64: officeImage })) },
    } });
    const button = ui.buttons.get('send-now');
    assert.equal(button.disabled, false);
    button.click({ isTrusted: false });
    assert.equal(ui.posted.length, 2);
    button.click({ isTrusted: true });
    const { message } = ui.posted.at(-1);
    assert.equal(message.method, 'ui/message');
    assert.equal(message.params._meta['openai/message'].send, true);
    assert.match(message.params.content[0].text, /左侧色块/);
    assert.deepEqual(message.params.content.slice(1), Array.from({ length: count }, () => ({ type: 'image', mimeType: 'image/jpeg', data: officeImage })));
    await ui.resolve(message.id, {});
  }
});
