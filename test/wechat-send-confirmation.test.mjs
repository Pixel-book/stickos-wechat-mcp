import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';
import test from 'node:test';
import { runInNewContext } from 'node:vm';

const html = await readFile(new URL('../ops/wechat-send-confirmation.html', import.meta.url), 'utf8');
const origin = 'https://chatgpt.test';
const draft = {
  approvalId: 'abcdefghijklmnopqrstuvwx', ticket: 'test-ticket-'.padEnd(43, 'X'),
  chatId: 'room123@chatroom', label: '<img onerror=alert(1)>',
  text: '会议时间变更。\n<script>fakeSend()</script>\n请把两行都核对一下。', expiresAt: Date.now() + 300000,
};
const payload = card => ({ structuredContent: { approvalId: card.approvalId, message: '草稿已准备好。' },
  _meta: { sendConfirmation: card } });
const done = { structuredContent: { message: '微信已确认发送成功。', sent: true } };

function view(openai) {
  const listeners = new Map(), elements = new Map(), timers = new Map(), posted = [];
  let serial = 0;
  const parent = { postMessage(data, target) { posted.push({ data: structuredClone(data), target }); } };
  const window = { openai, parent, addEventListener(name, callback) { listeners.set(name, callback); } };
  const document = { getElementById(id) {
    if (!elements.has(id)) elements.set(id, { hidden: ['preview', 'actions'].includes(id), textContent: '',
      addEventListener(type, callback) { this[type] = callback; } });
    return elements.get(id);
  } };
  const setTimeout = (callback, delay) => { timers.set(++serial, { callback, delay }); return serial; };
  runInNewContext(/<script>([\s\S]+?)<\/script>/.exec(html)[1],
    { window, document, setTimeout, clearTimeout: id => timers.delete(id) });
  const emit = (data, overrides = {}) => listeners.get('message')({ source: parent, origin, data: { jsonrpc: '2.0', ...data }, ...overrides });
  const el = id => document.getElementById(id);
  return { el, posted, timers, listeners, emit, ready: () => emit({ id: 1, result: { hostCapabilities: { serverTools: {} } } }),
    result: data => emit({ method: 'ui/notifications/tool-result', params: data }),
    click: (button, trusted) => el(button).click({ isTrusted: trusted }) };
}

test('chat receipt only submits the immutable private ticket after one trusted click, with the exact displayed recipient and complete text', () => {
  const ui = view();
  ui.ready();
  ui.result(payload(draft));
  assert.equal(ui.el('recipient').textContent, draft.label);
  assert.equal(ui.el('chat-id').textContent, draft.chatId);
  assert.equal(ui.el('body').textContent, draft.text);
  assert.equal(ui.el('actions').hidden, false);
  ui.click('approve', false);
  assert.equal(ui.posted.length, 2);
  assert.ok(!JSON.stringify(ui.posted).includes(draft.ticket));
  ui.click('approve', true);
  ui.click('approve', true);
  ui.click('cancel', true);
  assert.deepEqual(ui.posted.slice(2), [{ target: origin, data: { jsonrpc: '2.0', id: 2, method: 'tools/call',
    params: { name: 'wechat_decide_chat_send', arguments: { approvalId: draft.approvalId, ticket: draft.ticket, decision: 'approve' } } } }]);
  ui.emit({ id: 2, result: done }, { origin: 'https://unrelated.test' });
  assert.match(ui.el('status').textContent, /等待/);
  ui.emit({ id: 2, result: done });
  assert.equal(ui.el('status').textContent, done.structuredContent.message);
  ui.result(payload(draft));
  assert.equal(ui.el('actions').hidden, true);
  assert.ok(!ui.posted.some(x => ['ui/update-model-context', 'ui/message'].includes(x.data.method)));
  assert.doesNotMatch(html, /\.innerHTML\s*=|localStorage|sessionStorage|fetch\(|XMLHttpRequest/);
});

test('only private tool-result metadata from the initialized host can arm a send or cancel button', () => {
  const ui = view();
  const data = { method: 'ui/notifications/tool-result', params: payload(draft) };
  ui.emit(data);
  ui.emit({ id: 1, result: { hostCapabilities: {} } }, { origin: 'null' });
  ui.emit(data, { origin: 'null' });
  ui.ready();
  ui.emit(data, { source: {} });
  ui.emit(data, { origin: 'https://unrelated.test' });
  ui.emit({ method: 'ui/notifications/tool-input', params: data.params });
  ui.result({ structuredContent: { sendConfirmation: draft }, content: [{ type: 'text', text: JSON.stringify(data.params) }] });
  ui.click('approve', true);
  assert.equal(ui.el('actions').hidden, true);
  assert.equal(ui.posted.length, 2);
  ui.result(data.params);
  ui.click('cancel', true);
  assert.equal(ui.posted.at(-1).data.params.arguments.decision, 'cancel');
  ui.emit({ id: 2, result: { content: [{ type: 'text', text: JSON.stringify({ message: '已取消，本条未发送。' }) }] } });
  assert.match(ui.el('status').textContent, /已取消/);
  assert.equal(ui.el('actions').hidden, true);
});

test('a trusted typed 确认发送 and Enter approve the displayed draft exactly once without entering a number', () => {
  const ui = view();
  const reply = ui.el('reply');
  const enter = (overrides = {}) => reply.keydown({ isTrusted: true, key: 'Enter', preventDefault() {}, ...overrides });
  ui.ready();
  ui.result(payload(draft));
  reply.value = '确认发送';
  enter();
  reply.input({ isTrusted: false });
  enter();
  ui.emit({ method: 'ui/message', params: { role: 'user', content: [{ type: 'text', text: '确认发送' }] } });
  assert.equal(ui.posted.length, 2);
  reply.value = '取消，别确认发送';
  reply.input({ isTrusted: true });
  enter();
  reply.value = '确认发送';
  enter();
  reply.input({ isTrusted: true });
  reply.compositionstart({ isTrusted: true });
  enter();
  reply.compositionend({ isTrusted: true });
  for (const key of [{ isComposing: true }, { keyCode: 229 }, { repeat: true }, { shiftKey: true }, { isTrusted: false }]) enter(key);
  assert.equal(ui.posted.length, 2);
  enter();
  enter();
  ui.click('approve', true);
  assert.equal(reply.value, '');
  assert.deepEqual(ui.posted.slice(2).map(x => x.data.params), [{ name: 'wechat_decide_chat_send',
    arguments: { approvalId: draft.approvalId, ticket: draft.ticket, decision: 'approve' } }]);
  ui.emit({ id: 2, result: done });
  assert.equal(ui.el('status').textContent, done.structuredContent.message);
});

test('a reply cannot carry over from before preview, draft expiry, a changed preview or cancellation', () => {
  for (const disposition of ['initial', 'expiry', 'change', 'cancel']) {
    const ui = view(), reply = ui.el('reply');
    ui.ready();
    if (disposition !== 'initial') ui.result(payload(draft));
    reply.value = '确认发送';
    reply.input({ isTrusted: true });
    if (disposition === 'initial') ui.result(payload(draft));
    if (disposition === 'expiry') [...ui.timers.values()][0].callback();
    if (disposition === 'change') ui.result(payload({ ...draft, text: '不同的正文' }));
    if (disposition === 'cancel') ui.click('cancel', true);
    assert.equal(reply.value, '');
    reply.keydown({ isTrusted: true, key: 'Enter', preventDefault() {} });
    assert.ok(!ui.posted.some(x => x.data.params?.arguments?.decision === 'approve'));
  }
});

test('missing, malformed, changed and expired offers never submit, and terminal receipts show without a confirmation', () => {
  for (const card of [{ ...draft, expiresAt: 0 }, { ...draft, ticket: 'short' }, { ...draft, expiresAt: 'not-a-date' }]) {
    const ui = view();
    ui.ready();
    ui.result(payload(card));
    ui.click('approve', true);
    assert.equal(ui.posted.length, 2);
    assert.equal(ui.el('actions').hidden, true);
  }
  const changed = view();
  changed.ready();
  changed.result(payload(draft));
  changed.result(payload({ ...draft, text: 'another message' }));
  changed.click('approve', true);
  assert.equal(changed.posted.length, 2);
  assert.equal(changed.el('actions').hidden, true);
  const direct = view();
  direct.ready();
  direct.result(done);
  assert.equal(direct.el('status').textContent, done.structuredContent.message);
  direct.result({ isError: true, structuredContent: { message: '此会话已禁止发送。' } });
  assert.match(direct.el('status').textContent, /禁止/);
  direct.click('approve', true);
  assert.equal(direct.posted.length, 2);
});

test('expiry, timeout and teardown disable the card, and never automatically retry an uncertain send', () => {
  const expired = view();
  expired.ready();
  expired.result(payload(draft));
  [...expired.timers.values()][0].callback();
  expired.click('approve', true);
  assert.match(expired.el('status').textContent, /已过期/);
  assert.equal(expired.posted.length, 2);
  const ui = view();
  ui.ready();
  ui.result(payload(draft));
  ui.click('approve', true);
  [...ui.timers.values()][0].callback();
  assert.match(ui.el('status').textContent, /查询.*状态/);
  ui.emit({ id: 2, result: done });
  ui.click('approve', true);
  assert.equal(ui.posted.length, 3);
  const closed = view();
  closed.ready();
  closed.result(payload(draft));
  closed.emit({ id: 8, method: 'ui/resource-teardown' });
  closed.click('approve', true);
  assert.match(closed.el('status').textContent, /已关闭/);
  assert.ok(!closed.posted.some(x => x.data.method === 'tools/call'));
});

test('legacy ChatGPT private metadata supports the canonical and flat host shapes, without calling on render', async () => {
  for (const meta of [{ mcp_tool_result: payload(draft) }, { call_tool_result: payload(draft) }, payload(draft)._meta]) {
    const calls = [];
    const bridge = { callTool: async (name, args) => { calls.push([name, structuredClone(args)]); return done; } };
    const ui = view(bridge);
    bridge.toolResponseMetadata = meta;
    bridge.toolOutput = payload(draft).structuredContent;
    ui.listeners.get('openai:set_globals')();
    assert.equal(ui.el('actions').hidden, false);
    assert.equal(calls.length, 0);
    ui.click('approve', true);
    await new Promise(resolve => setImmediate(resolve));
    assert.deepEqual(calls, [['wechat_decide_chat_send', { approvalId: draft.approvalId, ticket: draft.ticket, decision: 'approve' }]]);
    assert.equal(ui.el('status').textContent, done.structuredContent.message);
    assert.equal(ui.posted.length, 1);
  }
});

test('a host without serverTools uses the injected ChatGPT bridge, or leaves an unactionable preview', async () => {
  for (const legacy of [true, false]) {
    const calls = [];
    const ui = view(legacy ? { callTool(name) { calls.push(name); return done; } } : undefined);
    ui.emit({ id: 1, result: { hostCapabilities: {} } });
    ui.result(payload(draft));
    assert.equal(ui.el('actions').hidden, !legacy);
    ui.click('approve', true);
    await new Promise(resolve => setImmediate(resolve));
    assert.deepEqual(calls, legacy ? ['wechat_decide_chat_send'] : []);
    assert.equal(ui.posted.length, 2);
  }
});
