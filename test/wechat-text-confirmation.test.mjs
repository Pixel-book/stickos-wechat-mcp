import assert from 'node:assert/strict';
import test from 'node:test';
import { createWechatTextConfirmation } from '../ops/wechat-text-confirmation.mjs';

const args = { chatId: 'fixture', text: '这是一条合成消息。', idempotencyKey: 'fixture-key' };
const ticket = 'T'.repeat(43);
const owner = 'authenticated-owner';
const chat = 'private-chat';
function host(options = {}) {
  const calls = [], previews = [];
  let now = Date.UTC(2026, 1), sequence = 30;
  const adapter = createWechatTextConfirmation({ ownerId: owner, now: () => now,
    isOwnerConversation: id => [chat, 'other-chat'].includes(id),
    callTool: async request => {
      calls.push(request);
      if (request.name === 'wechat_decide_chat_send') {
        if (options.decide) return options.decide();
        return { structuredContent: { sent: request.arguments.decision === 'approve' }, _meta: { ticket } };
      }
      return options.send ?? { structuredContent: { sent: false }, _meta: { sendConfirmation: {
        label: '测试对象', chatId: args.chatId, text: args.text, approvalId: 'D'.repeat(24),
        ticket, expiresAt: new Date(now + 70_000).toISOString(),
      } } };
    },
    showPreview: async (id, preview) => {
      previews.push([id, preview]);
      return options.show ? options.show() : ++sequence;
    },
  });
  const reply = (text = '确认发送', seq = ++sequence) => adapter.accept(owner, chat, { text, sequence: seq });
  return { adapter, calls, previews, reply, send: () => adapter.sendText(owner, chat, args), advance: ms => { now += ms; } };
}

test('host keeps the ticket out of model output and previews, consumes one independent verified message after preview', async () => {
  const h = host();
  assert.deepEqual(await h.send(), { state: 'awaiting_reply' });
  assert.deepEqual(h.calls, [{ name: 'wechat_send_message', arguments: args, _meta: { 'stickos/user-text-confirmation': true } }]);
  assert.deepEqual(h.previews[0], [chat, { chatId: args.chatId, label: '测试对象', text: args.text,
    prompt: '核对收件人和全文后，回复「确认发送」或「取消」。' }]);
  const e = { text: '确认发送', sequence: 32 };
  assert.deepEqual(await h.adapter.accept('not-owner', chat, e), { handled: false });
  assert.equal((await h.adapter.sendText(owner, 'public-room', args)).state, 'unavailable');
  assert.deepEqual(await h.adapter.accept(owner, 'public-room', e), { handled: false });
  assert.equal((await h.adapter.accept(owner, 'other-chat', e)).state, 'no_matching_preview');
  for (const seq of [0, 31, '100', NaN]) assert.equal((await h.reply('确认发送', seq)).state, 'no_matching_preview');
  for (const text of ['同意', '确认发送 4281', '对方说「确认发送」', ' 确认发送']) assert.equal((await h.reply(text)).handled, false);
  assert.equal(h.calls.length, 1);
  const approved = await h.reply();
  assert.deepEqual(approved, { handled: true, state: 'mcp_result', result: { structuredContent: { sent: true } } });
  assert.deepEqual(h.calls[1].arguments, { approvalId: 'D'.repeat(24), ticket, decision: 'approve' });
  assert.equal((await h.reply()).state, 'no_matching_preview');
  assert.equal(h.calls.length, 2);
});

test('duplicate offers, conflicting new messages, missing full preview, expiry, and logout cannot authorize stale drafts', async () => {
  const h = host();
  await h.send();
  assert.equal((await h.send()).state, 'preview_already_pending');
  assert.equal((await h.adapter.sendText(owner, chat, { ...args, text: '不同的正文' })).state, 'cancel_before_new_preview');
  assert.equal((await h.reply()).state, 'cancel_before_new_preview');
  assert.equal((await h.reply('取消')).result.structuredContent.sent, false);
  assert.equal(h.calls[1].arguments.decision, 'cancel');
  assert.equal(h.calls.length, 2);
  await h.send();
  assert.equal((await h.adapter.sendText(owner, 'other-chat', args)).state, 'preview_in_another_chat');
  assert.equal(h.previews.length, 2);
  assert.equal((await h.reply('确认发送', 32)).state, 'no_matching_preview');
  h.advance(80_000);
  assert.equal((await h.reply()).state, 'no_matching_preview');
  await h.send();
  h.adapter.close();
  assert.equal((await h.send()).state, 'unavailable');
  assert.equal((await h.reply()).handled, false);
  const invalid = host({ show: () => null });
  assert.equal((await invalid.send()).state, 'preview_unavailable');
  assert.equal((await invalid.reply()).state, 'no_matching_preview');
});

test('a reply before preview delivery and parallel or repeated decisions never cause a second send', async () => {
  let releasePreview, releaseDecision;
  const h = host({
    show: () => new Promise(resolve => { releasePreview = resolve; }),
    decide: () => new Promise((_, reject) => { releaseDecision = reject; }),
  });
  const preparing = h.send();
  await new Promise(resolve => setImmediate(resolve));
  assert.equal((await h.reply()).state, 'no_matching_preview');
  releasePreview(32);
  await preparing;
  const deciding = h.reply('确认发送', 33);
  assert.equal((await h.reply('确认发送', 34)).state, 'decision_in_progress');
  releaseDecision(new Error('connection lost'));
  assert.equal((await deciding).state, 'receipt_unknown');
  assert.equal((await h.reply()).state, 'no_matching_preview');
  assert.equal(h.calls.length, 2);
});

test('direct or declined MCP results are returned as received with private metadata removed', async () => {
  for (const sent of [true, false]) {
    const h = host({ send: { structuredContent: { sent }, _meta: { ticket } } });
    assert.deepEqual(await h.send(), { state: 'mcp_result', result: { structuredContent: { sent } } });
    assert.deepEqual(h.previews, []);
    assert.equal((await h.reply()).state, 'no_matching_preview');
  }
});
