import { createHash } from 'node:crypto';

const phrase = '确认发送';
const hostCapability = 'stickos/user-text-confirmation';
const sequenceValid = value => Number.isSafeInteger(value) && value >= 0;

function publicResult(result) {
  const { _meta, ...visible } = result;
  return visible;
}

/**
 * Instantiate in the trusted chat host, once per owner and OAuth connection. Destroy on logout.
 * isOwnerConversation checks the host's trusted private-chat registry. IDs for sendText and accept
 * come from the host's authenticated event, never from tool arguments. callTool is the authenticated
 * MCP client's callTool(params). showPreview must display both
 * recipient fields and the entire text verbatim, privately to this owner, and resolve with the
 * posted preview's sequence in that conversation. A host that truncates must reject the preview.
 * Pass accept() ONLY original, authenticated human chat events. Never register it as a model tool.
 * sequence is the platform's ordered position shared by previews and human messages, not arrival time.
 */
export function createWechatTextConfirmation({ ownerId, isOwnerConversation, callTool, showPreview, now = Date.now }) {
  if (typeof ownerId !== 'string' || !ownerId || typeof isOwnerConversation !== 'function' ||
      typeof callTool !== 'function' || typeof showPreview !== 'function') {
    throw new TypeError('需要指定本人账号、私聊校验、已授权的 MCP 连接和预览发送方法。');
  }
  const pending = new Map();
  let closed = false;

  function forget(chat, slot) {
    if (pending.get(chat) !== slot) return;
    clearTimeout(slot.timer);
    pending.delete(chat);
  }
  function setExpiry(chat, slot, expires) {
    clearTimeout(slot.timer);
    slot.expires = expires;
    slot.timer = setTimeout(() => forget(chat, slot), Math.max(0, expires - now()));
    slot.timer.unref();
  }
  function current(chat) {
    const slot = pending.get(chat);
    if (slot && slot.expires <= now()) forget(chat, slot);
    return pending.get(chat);
  }
  function belongs(sender, chat) {
    return !closed && sender === ownerId && typeof chat === 'string' && chat.length > 0 && isOwnerConversation(chat) === true;
  }

  async function sendText(sender, chat, args) {
    if (!belongs(sender, chat)) return { state: 'unavailable' };
    args = { ...args };
    const fingerprint = createHash('sha256').update(JSON.stringify([args.chatId, args.text,
      args.idempotencyKey, args.requireConfirmation, args.requireDirect])).digest('hex');
    const active = current(chat);
    if (active) {
      if (fingerprint !== active.fingerprint) active.ambiguous = true;
      return { state: active.ambiguous ? 'cancel_before_new_preview' : 'preview_already_pending' };
    }
    if (pending.size >= 64) return { state: 'too_many_previews' };
    const slot = { fingerprint };
    pending.set(chat, slot);
    setExpiry(chat, slot, now() + 60_000);
    try {
      const result = await callTool({ name: 'wechat_send_message', arguments: args, _meta: { [hostCapability]: true } });
      const card = result._meta?.sendConfirmation;
      if (!card) return { state: 'mcp_result', result: publicResult(result) };
      const expires = Date.parse(card.expiresAt);
      if (current(chat) !== slot || !belongs(sender, chat) || card.chatId !== args.chatId || card.text !== args.text ||
          typeof card.label !== 'string' || typeof card.approvalId !== 'string' || !/^[\w-]{24}$/.test(card.approvalId) ||
          typeof card.ticket !== 'string' || !/^[\w-]{43}$/.test(card.ticket) ||
          !Number.isFinite(expires) || expires <= now() || expires - now() > 86_400_000) return { state: 'preview_unavailable' };
      if ([...pending.values()].some(other => other !== slot && other.ticket === card.ticket)) return { state: 'preview_in_another_chat' };
      slot.id = card.approvalId;
      slot.ticket = card.ticket;
      setExpiry(chat, slot, expires);
      const sequence = await showPreview(chat, { chatId: card.chatId, label: card.label, text: card.text,
        prompt: '核对收件人和全文后，回复「确认发送」或「取消」。' });
      if (current(chat) !== slot || !sequenceValid(sequence)) return { state: 'preview_unavailable' };
      slot.sequence = sequence;
      return { state: slot.ambiguous ? 'cancel_before_new_preview' : 'awaiting_reply' };
    } finally {
      if (slot.sequence === undefined) forget(chat, slot);
    }
  }

  async function accept(sender, chat, { text, sequence }) {
    if (!belongs(sender, chat) || (text !== phrase && text !== '取消')) return { handled: false };
    const slot = current(chat);
    if (!slot || !sequenceValid(slot.sequence) || !sequenceValid(sequence) || sequence <= slot.sequence) {
      return { handled: true, state: 'no_matching_preview' };
    }
    if (slot.ambiguous && text === phrase) return { handled: true, state: 'cancel_before_new_preview' };
    if (slot.deciding) return { handled: true, state: 'decision_in_progress' };
    slot.deciding = true;
    try {
      const result = await callTool({ name: 'wechat_decide_chat_send',
        arguments: { approvalId: slot.id, ticket: slot.ticket, decision: text === phrase ? 'approve' : 'cancel' } });
      return { handled: true, state: 'mcp_result', result: publicResult(result) };
    } catch {
      return { handled: true, state: 'receipt_unknown', approvalId: slot.id };
    } finally {
      forget(chat, slot);
    }
  }
  return { sendText, accept, close() {
    closed = true;
    for (const [chat, slot] of pending) forget(chat, slot);
  } };
}
