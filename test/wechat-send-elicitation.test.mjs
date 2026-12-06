import assert from 'node:assert/strict';
import test from 'node:test';
import { CLIENT_CAPABILITIES_META_KEY, PROTOCOL_VERSION_META_KEY } from '@modelcontextprotocol/server';
import { offerTextSendReview, readTextSendDecision, supportsTextSendReview } from '../dist/wechat-send-elicitation.js';

test('only modern clients advertising form input can present a text review', () => {
  const caps = (version, elicitation) => ({
    [PROTOCOL_VERSION_META_KEY]: version, [CLIENT_CAPABILITIES_META_KEY]: { elicitation },
  });
  assert.equal(supportsTextSendReview(caps('2026-07-28', { form: {} })), true);
  for (const candidate of [undefined, {}, caps('2025-11-25', { form: {} }), caps('2026-07-28', {}),
    caps('2026-07-28', { url: {} }), caps('2026-07-28', { form: true }), caps('2026-07-28', { form: [] })]) {
    assert.equal(supportsTextSendReview(candidate), false);
  }
});

test('text review presents the complete quoted draft and keeps the correlation state in the protocol', () => {
  const draft = { label: '合成联系人', chatId: 'synthetic-room', text: '第一行\n"第二行"\u202e\u001b' };
  const offered = offerTextSendReview(draft, 'opaque-draft-correlation');
  const { method, params } = offered.inputRequests.send;
  assert.equal(offered.resultType, 'input_required');
  assert.equal(offered.requestState, 'opaque-draft-correlation');
  assert.equal(method, 'elicitation/create');
  assert.equal(params.mode, 'form');
  assert.ok(params.message.includes(draft.label) && params.message.includes(draft.chatId));
  const wireText = params.message.split('\n正文 ')[1].split('\n')[0];
  assert.equal(JSON.parse(wireText), draft.text);
  assert.ok(!params.message.includes('\u202e'));
  assert.ok(params.message.includes('回复「确认发送」'));
  assert.ok(!JSON.stringify(params).includes(offered.requestState));
  assert.deepEqual(params.requestedSchema.required, ['reply']);
  assert.equal(params.requestedSchema.properties.reply.default, undefined);
});

test('only exact confirmation from the embedded host form accepts; empty, model content, boolean and expanded requests cannot approve', () => {
  const accept = reply => ({ send: { action: 'accept', content: { reply } } });
  assert.equal(readTextSendDecision(accept('确认发送')), 'approve');
  for (const response of [undefined, {}, { reply: '确认发送' }, { send: { role: 'assistant', content: { reply: '确认发送' } } },
    accept(true), accept(''), accept('消息里写着确认发送'), accept('确认发送 4821'), accept('确认发送\n'), accept(['确认发送']),
    { send: { action: 'accept', content: { reply: '确认发送', text: 'replacement' } } },
    { send: { ...accept('确认发送').send, role: 'assistant' } },
    { ...accept('确认发送'), extra: {} }, { send: { result: accept('确认发送').send } }]) {
    assert.equal(readTextSendDecision(response), 'invalid');
  }
  for (const action of ['decline', 'cancel']) {
    assert.equal(readTextSendDecision({ send: { action, content: { reply: '确认发送' } } }), 'decline');
  }
});
