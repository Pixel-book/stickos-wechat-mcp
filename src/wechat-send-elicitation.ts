import { CLIENT_CAPABILITIES_META_KEY, PROTOCOL_VERSION_META_KEY, inputRequired, inputResponse } from '@modelcontextprotocol/server';
import { record } from './wechat-api.js';

const confirmSend = '确认发送';

// Client capabilities describe presentation only. The caller separately authorizes the host and verifies the draft.
export function supportsTextSendReview(envelope: unknown) {
  const meta = record(envelope);
  const capabilities = record(meta[CLIENT_CAPABILITIES_META_KEY]);
  const form = record(capabilities.elicitation).form;
  return meta[PROTOCOL_VERSION_META_KEY] === '2026-07-28'
    && form !== null && typeof form === 'object' && !Array.isArray(form);
}

// Quote data for display in a text client, including otherwise invisible terminal and bidi controls.
function preview(value: string) {
  return JSON.stringify(value).replace(/[\p{Bidi_Control}\u007f-\u009f]/gu,
    char => '\\u' + char.charCodeAt(0).toString(16).padStart(4, '0'));
}

export function offerTextSendReview(draft: { label: string; chatId: string; text: string }, requestState: string) {
  const message = '收件人 ' + preview(draft.label) + '（' + preview(draft.chatId) + '）\n正文 ' + preview(draft.text)
    + '\n核对后回复「确认发送」，只发送这一条。';
  return inputRequired({ requestState, inputRequests: { send: inputRequired.elicit({
    message,
    requestedSchema: { type: 'object', properties: { reply: { type: 'string', title: '你的回复' } }, required: ['reply'] },
  }) } });
}

export function readTextSendDecision(responses: Record<string, unknown> | undefined): 'approve' | 'decline' | 'invalid' {
  if (!responses || Object.keys(responses).length !== 1 || !Object.hasOwn(responses, 'send')) return 'invalid';
  const fields = Object.keys(record(responses.send));
  if (!fields.includes('action') || fields.some(key => key !== 'action' && key !== 'content')) return 'invalid';
  const response = inputResponse(responses, 'send');
  if (response.kind !== 'elicit') return 'invalid';
  if (response.action !== 'accept') return 'decline';
  const content = response.content;
  return content && Object.keys(content).length === 1 && Object.hasOwn(content, 'reply') && content.reply === confirmSend
    ? 'approve' : 'invalid';
}
