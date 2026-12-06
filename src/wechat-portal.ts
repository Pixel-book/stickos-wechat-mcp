import { raw, Router, urlencoded } from 'express';
import type { Request, Response } from 'express';
import { chatIdSchema } from './config.js';
import type { AuthConfig, HubConfig } from './config.js';
import { matchedTotpSteps, matchesSecret, newToken, sha256, verifyMasterPassword } from './credentials.js';
import type { State } from './state.js';
import type { Wechat } from './wechat.js';
import { chatCatalogs } from './wechat-account.js';
import type { ChatCatalog, PolicyChat, WechatAccounts, WxAccount } from './wechat-account.js';
import type { LoginStatus, WxLogin } from './wechat-login.js';
import { ruleSendMode, sendModes } from './wechat-vault.js';
import type { LocalEvent, Rule } from './wechat-vault.js';
import { WxApiError } from './wechat-api.js';
import type { NativeLoginProgress } from './wechat-api.js';
import { attachmentMimes, browserAttachment, maxBrowserAttachmentRequestBytes } from './wechat-media.js';
import { inspectDocument } from './wechat-media-analysis.js';

const path = '/wechat/manage';
const policyPath = path + '?policy=1#policy';
const sessionLifetime = 15 * 60_000;
const challengeLifetime = 5 * 60_000;
const sidCookie = 'wx_manage_sid';
const challengeCookie = 'wx_manage_begin';
const portalCsp = "default-src 'none'; style-src 'unsafe-inline'; img-src 'self'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'";
const cookieId = /^[A-Za-z0-9_-]{43}$/;
const draftId = /^[A-Za-z0-9_-]{24}$/;
const date = new Intl.DateTimeFormat('zh-CN', { timeZone: 'Asia/Shanghai', dateStyle: 'medium', timeStyle: 'short' });
const parse = urlencoded({ extended: false, limit: '4kb', parameterLimit: 12, inflate: false });
const parsePolicy = urlencoded({ extended: false, limit: '28kb', parameterLimit: 12, inflate: false });
const parseAttachment = raw({ type: 'multipart/form-data', limit: maxBrowserAttachmentRequestBytes, inflate: false });

type Session = { csrf: string; expires: number; accountId: string; accountRevision: number; eventView: string;
  streams: number; streamEnds: Set<() => void>; directReview?: DirectReview };
type DirectReview = { ticket: string; target: PolicyChat; catalog: ChatCatalog; stamp: string; expires: number; listen: boolean; retain: boolean };
type Intent = { loginAccount?: string; uploadId?: string; downloadId?: string; receiptId?: string; showPolicy?: boolean };
type Challenge = Intent & { csrf: string; expires: number };
type Selection = { session: Session; account: WxAccount };
type UploadSelection = { selected: Selection; revision: number; signal: AbortSignal };
const labels: Record<string, string> = {
  checking: '正在检查', online: '在线', network_error: '网络异常', daemon_unavailable: '微信进程未响应',
  native_access_denied: '账号无法核对', login_required: '需要重新登录', reconnecting: '正在重新连接',
  account_changed: '检测到账号变化', preparing: '正在尝试恢复登录', awaiting_scan: '等待扫码',
  awaiting_approval: '请在手机确认', qr_expired: '二维码已过期', login_error: '登录准备失败',
  auto_login_paused: '自动准备登录已暂停', thread_missing: '会话不存在，监听暂停',
  thread_unverified: '无法核对会话身份，监听暂停', native_cursor_expired: '监听记录中断，已接续最近事件',
  message_read_unavailable: '消息补收达到重试上限', message_read_invalid: '消息资料与事件不符或超出读取范围',
  recall_copy_available: '已留有本机副本', recall_original_unavailable: '撤回前未保存原文',
};
const nativeLoginLabels: Record<NativeLoginProgress['state'], string> = {
  awaiting_approval: '请在手机确认微信登录', expired: '登录确认已超时', failed: '微信登录未完成',
  cancelled: '微信登录已取消', needs_login: '需要重新准备微信登录',
};
const eventLabels: Record<LocalEvent['kind'], string> = { message: '收到已授权监听的消息', message_recalled: '微信消息已撤回', login: '微信登录', connection: '微信连接',
  rule_invalid: '监听异常', rule_restored: '监听已恢复', event_gap: '监听记录' };
const notificationLabels = { disabled: '未配置', watching: '等待异常事件', queued: '已进入通知队列',
  provider_accepted: '通知渠道已受理', delivery_unknown: '通知送达待核对', receipt_unavailable: '暂时无法核对通知回执',
  expired: '通知已过期', paused: '通知通道暂停', auth_failed: '通知凭据被拒绝', failed: '通知处理失败' };
const feedback: Record<string, string> = {
  policy_saved: '会话权限已保存。', denied: '已拒绝发送。', draft_missing: '发送草稿已处理或过期。',
  direct_granted: '已开启长期发送授权。此会话的普通文本可直接发送。',
  direct_revoked: '已撤销长期发送授权。此会话现在需要逐条审批。',
  send_processed: '发送已交给微信。可在最近发送回执中核对状态。',
  send_check_required: '请打开最近发送回执，查看微信返回的状态。',
  login_not_needed: '当前账号暂不需要扫码。', login_started: '正在恢复登录。需要扫码时会在这里显示二维码。',
  login_pending: '已有一个登录请求。', login_retry_later: '暂时无法开始登录，请稍后再试。',
  operator_unavailable: '登录代理尚未配置。',
  attachment_ready: '附件已加入草稿。请核对收件人和文件，再确认发送。',
  approval_queue_full: '待确认草稿已达到上限，请先处理其他草稿。',
};

const escape = (s: unknown) => String(s ?? '').replace(/[&<>"']/g, ch =>
  ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' })[ch]!);
const val = (source: unknown, key: string) => source && typeof source === 'object'
  && typeof (source as Record<string, unknown>)[key] === 'string' ? (source as Record<string, string>)[key] : undefined;
const formatted = (time: number | string | null | undefined) => time ? date.format(new Date(time)) : '暂无';
const input = (name: string, value: string) => '<input type="hidden" name="' + name + '" value="' + escape(value) + '">';
const uploadPath = (id: string) => path + '/send?upload=' + id;
const downloadPath = (id: string) => path + '?download=' + id;
const receiptPath = (id: string) => path + '/send?receipt=' + id;
const receiptStates = new Map([
  ['accepted', '微信已受理'], ['succeeded', '微信确认已发送'], ['queued', '等待微信处理'],
  ['running', '微信正在处理'], ['needs_review', '受理状态待核对'], ['needs_login', '微信需要恢复登录'],
  ['cancelled', '发送已取消'], ['unsupported', '当前传输不受支持'], ['rejected', '微信未受理'],
  ['failed', '发送未完成'], ['expired', '发送任务已到期'],
]);
const receiptPhases = new Map([
  ['preparing', '准备附件'], ['reserving', '申请分段上传'], ['uploading', '上传附件'],
  ['submitting', '等待微信受理'], ['readback', '核对上传文件'],
]);
const catalogLabels: Record<ChatCatalog, string> = { recent: '最近会话', contacts: '联系人', groups: '群聊' };
const sendModeLabels = { disabled: '禁止发送', approval: '逐条审批', direct: '长期授权直接发送文本' };

function policyFields(session: Session) {
  return input('csrf', session.csrf) + input('account', session.accountId) + input('view', session.eventView);
}

function policyFlags(rule?: Rule, blocked = false) {
  const sendMode = rule ? ruleSendMode(rule) : blocked ? 'disabled' : 'approval';
  const checkbox = (name: string, label: string, checked?: boolean) => '<label><input type="checkbox" name="' + name + '"'
    + (checked ? ' checked' : '') + '>' + label + '</label>';
  return checkbox('listen', '监听新消息', rule?.listen)
    + checkbox('retain', '从开启起长期保存新收录的消息', rule?.retain)
    + '<label>发送权限<select name="sendMode">' + sendModes.map(mode => '<option value="' + mode + '"'
      + (mode === sendMode ? ' selected' : '') + '>' + sendModeLabels[mode] + '</option>').join('') + '</select></label>'
    + (rule?.directSend ? '<p class="small">长期发送授权自 ' + formatted(rule.directSend.since) + ' 生效。</p>' : '');
}

function policyStamp(rule?: Rule, blocked = false) {
  return rule ? sha256(JSON.stringify([rule.updatedAt, rule.listen, rule.retain, rule.sendId, rule.listenId, rule.retainId, rule.directSend?.id])) : blocked ? 'blocked' : 'none';
}

function policySearch(session: Session, source: ChatCatalog = 'recent', query = '') {
  return '<form method="post" action="' + path + '/policy">' + policyFields(session)
    + '<label for="policy-catalog">查找范围</label><select id="policy-catalog" name="catalog">'
    + (Object.keys(catalogLabels) as ChatCatalog[]).map(key => '<option value="' + key + '"'
      + (key === source ? ' selected' : '') + '>' + catalogLabels[key] + '</option>').join('')
    + '</select><label for="policy-query">名称、备注或会话 ID（可选）</label>'
    + '<input id="policy-query" name="query" type="search" maxlength="256" autocomplete="off" value="' + escape(query) + '">'
    + '<button class="primary" name="action" value="find">查找会话</button></form>';
}

function eventSummary(event: LocalEvent & { cursor: number }) {
  const description = eventLabels[event.kind] + (event.state ? ' · ' + (labels[event.state] ?? event.state) : '');
  return { cursor: event.cursor, time: formatted(event.time), description, chatId: event.chatId };
}

const liveEvents = `(() => {
  const panel = document.getElementById('recent-events');
  const status = panel.querySelector('[role=status]');
  const list = panel.querySelector('ul');
  const empty = panel.querySelector('[data-empty]');
  const url = new URL(panel.dataset.stream, window.location.href);
  let cursor = Number(url.searchParams.get('after'));
  const stream = new EventSource(url);
  const stop = () => {
    stream.close();
    list.replaceChildren();
    empty.hidden = true;
    status.textContent = '实时更新已结束。刷新管理页后继续。';
  };
  stream.addEventListener('open', () => { status.textContent = '实时更新中'; });
  stream.addEventListener('stopped', stop);
  stream.addEventListener('error', () => {
    if (stream.readyState === EventSource.CLOSED) stop();
    else status.textContent = '事件流断开，正在重连。';
  });
  stream.addEventListener('message', (message) => {
    const event = JSON.parse(message.data);
    if (!Number.isSafeInteger(event.cursor) || event.cursor <= cursor) return;
    cursor = event.cursor;
    const entry = document.createElement('li');
    entry.textContent = [event.time, event.description, event.chatId].filter(Boolean).join(' · ');
    list.prepend(entry);
    if (list.children.length > 12) list.lastElementChild.remove();
    empty.hidden = true;
  });
  window.addEventListener('pagehide', stop);
})();`;

function cookie(req: Request, name: string) {
  const value = (req.get('cookie') ?? '').split(';').map(v => v.trim()).find(v => v.startsWith(name + '='))?.slice(name.length + 1);
  return value && cookieId.test(value) ? value : undefined;
}

function doc(title: string, body: string, refresh = false) {
  return [
    '<!doctype html><html lang="zh-CN"><head><meta charset="utf-8">',
    '<meta name="viewport" content="width=device-width,initial-scale=1">',
    refresh ? '<meta http-equiv="refresh" content="7">' : '',
    '<title>', escape(title), '</title><style>',
    ':root{color-scheme:light;--bg:#edf3ef;--ink:#182820;--muted:#52635a;--line:#d6e4dc;--green:#205d42}',
    '*{box-sizing:border-box}body{margin:0;background:var(--bg);color:var(--ink);font:16px/1.55 system-ui,sans-serif}',
    'main{max-width:60rem;margin:auto;padding:clamp(1rem,4vw,2.5rem)}header{display:flex;gap:1rem;align-items:start;justify-content:space-between;flex-wrap:wrap}',
    'h1,h2,p{margin:0 0 .7rem}h1{font-size:clamp(1.55rem,5vw,2.2rem);letter-spacing:-.035em}h2{font-size:1.13rem}',
    'section,details{background:#fff;border:1px solid var(--line);border-radius:.8rem;padding:1rem;margin:1rem 0}',
    'summary{cursor:pointer;font-weight:650}.grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(min(100%,17rem),1fr));gap:0 1rem}',
    'dl{margin:.5rem 0;display:grid;grid-template-columns:8.2rem minmax(0,1fr);gap:.35rem}dt,.muted{color:var(--muted)}dd{margin:0;overflow-wrap:anywhere}',
    'a{color:var(--green)}label{display:block;margin:.45rem 0}input:not([type=checkbox]),select,button{font:inherit;border:1px solid #829b89;border-radius:.45rem;padding:.45rem .65rem}',
    'input:not([type=checkbox]),select{width:min(100%,24rem);display:block}input[type=checkbox]{width:1.05rem;height:1.05rem;vertical-align:middle;margin-right:.35rem}',
    'button{cursor:pointer;background:white;color:var(--ink);margin:.3rem .35rem .3rem 0}.primary{background:var(--green);color:#fff;border-color:var(--green)}',
    'ul{padding-left:1.25rem}li{margin:.3rem 0}pre{white-space:pre-wrap;overflow-wrap:anywhere;max-height:15rem;overflow:auto;padding:.5rem;background:#eef4f1}',
    '.notice{background:#dbeee2;border-radius:.55rem;padding:.65rem .9rem}.qr{width:min(100%,235px);height:auto;display:block;margin:.8rem 0}',
    '.signin{max-width:28rem;margin:5vh auto}.small{font-size:.9rem}code,.chat-label{overflow-wrap:anywhere}',
    '</style></head><body><main>', body, '</main></body></html>',
  ].join('');
}

export function createWechatPortal(config: HubConfig, auth: AuthConfig, core: State, accounts: WechatAccounts,
  wechatByAccount: ReadonlyMap<string, Wechat>, login: WxLogin, network: (req: Request) => string, now: () => number) {
  const router = Router();
  const pages = new Map<string, Challenge>();
  const sessions = new Map<string, Session>();
  const uploadSessions = new WeakMap<Response, UploadSelection>();
  let activeDownloads = 0;
  let activeUpload = false;
  const secure = config.publicOrigin.startsWith('https:');
  const options = { path, secure, httpOnly: true, sameSite: 'strict' as const };
  const redirect = (res: Response, status?: string) => res.redirect(303, path + (status ? '?status=' + status : ''));
  const housekeeping = () => {
    const time = now();
    for (const [key, session] of sessions) if (session.expires <= time) {
      sessions.delete(key);
      for (const close of session.streamEnds) close();
    }
    for (const [key, page] of pages) if (page.expires <= time) pages.delete(key);
  };
  function authSession(req: Request) {
    housekeeping();
    const id = cookie(req, sidCookie);
    return id ? sessions.get(sha256(id)) : undefined;
  }

  router.use((_req, res, next) => {
    res.set({
      'Cache-Control': 'private, no-store', 'Referrer-Policy': 'same-origin', 'X-Frame-Options': 'DENY',
      'X-Content-Type-Options': 'nosniff', 'Permissions-Policy': 'camera=(), microphone=(), geolocation=()',
      'Content-Security-Policy': portalCsp,
    });
    next();
  });

  function loginAccount(req: Request) {
    const token = val(req.query, 'login');
    if (!token) return;
    for (const [accountId, wechat] of wechatByAccount) {
      if (wechat.acceptsLoginLink(token)) return accountId;
    }
  }

  function uploadOwner(id: string) {
    for (const [accountId, wechat] of wechatByAccount) {
      const account = accounts.entries.get(accountId);
      const target = account && wechat.uploadDraft(account, id);
      if (account && target) return { account, target };
    }
  }

  function downloadOwner(id: string) {
    for (const [accountId, wechat] of wechatByAccount) {
      const account = accounts.entries.get(accountId);
      const target = account && wechat.mediaDownloadDetails(account, id);
      if (account && target) return { account, target };
    }
  }

  function chooseAttachmentAccount(res: Response, session: Session, account: WxAccount, kind: 'upload' | 'download', id: string) {
    const request = kind === 'upload' ? '上传' : '下载';
    const body = '<h1>选择' + request + '请求的账号</h1><section><p>该请求属于 ' + escape(account.label) + '。</p>'
      + '<form method="post" action="' + path + '">' + input('csrf', session.csrf) + input('account', session.accountId)
      + input('selectAccount', account.id) + input(kind, id)
      + '<button class="primary">切换账号并继续</button></form></section><a href="' + path + '">回到微信管理</a>';
    return res.type('html').send(doc('切换微信账号', body));
  }

  function loginForm(req: Request, res: Response, intent: Intent = {}, error = '', status = 200) {
    const key = network(req);
    housekeeping();
    if (pages.size >= 300 || !core.allowRequest('manage-page:' + key, 30, 15 * 60_000, now())) {
      return res.status(429).type('html').send(doc('微信管理', '<h1>请稍后刷新</h1>'));
    }
    const id = newToken();
    const csrf = newToken();
    pages.set(sha256(id), { ...intent, csrf, expires: now() + challengeLifetime });
    res.cookie(challengeCookie, id, { ...options, maxAge: challengeLifetime });
    const master = auth.requireMasterPassword
      ? '<label for="master">主口令</label><input id="master" name="master" type="password" autocomplete="current-password" maxlength="100" required>' : '';
    const form = '<div class="signin"><h1>StickOS 微信管理</h1><section>' + (error ? '<p class="notice" role="alert">' + escape(error) + '</p>' : '')
      + (intent.loginAccount ? '<p class="muted">已收到登录请求。认证后可以查看连接状态或准备二维码。</p>' : '')
      + (intent.uploadId ? '<p class="muted">认证后可以查看附件上传请求。</p>' : '')
      + (intent.downloadId ? '<p class="muted">认证后可以查看并确认附件下载。</p>' : '')
      + (intent.receiptId ? '<p class="muted">认证后可以查看发送回执。</p>' : '')
      + (intent.showPolicy ? '<p class="muted">认证后可以管理会话的发送权限。</p>' : '')
      + '<form method="post" action="' + path + '/session">' + input('csrf', csrf)
      + '<label for="code">验证器 6 位动态码</label><input id="code" name="code" type="password" inputmode="numeric" autocomplete="one-time-code" maxlength="6" pattern="[0-9]{6}" required>'
      + master + '<button class="primary">进入管理页</button></form></section></div>';
    return res.status(status).type('html').send(doc('微信管理', form));
  }

  function context(req: Request, res: Response) {
    const session = authSession(req);
    if (!session) { res.sendStatus(401); return; }
    const account = accounts.entries.get(session.accountId);
    if (!account) { res.sendStatus(403); return; }
    return { session, account };
  }

  function writeContext(req: Request, res: Response, fields: unknown = req.body) {
    const selected = context(req, res);
    if (!selected) return;
    if (req.get('origin') !== config.publicOrigin || !matchesSecret(val(fields, 'csrf') ?? '', selected.session.csrf)
      || val(fields, 'account') !== selected.account.id) { res.sendStatus(403); return; }
    const id = cookie(req, sidCookie)!;
    if (!core.allowRequest('manage-write:' + sha256(id), 35, 60_000, now())) { res.sendStatus(429); return; }
    return selected;
  }

  router.post('/session', parse, (req, res) => {
    if (req.get('origin') !== config.publicOrigin) return res.sendStatus(403);
    housekeeping();
    const id = cookie(req, challengeCookie);
    const digest = id && sha256(id);
    const challenge = digest && pages.get(digest);
    if (!challenge || !matchesSecret(val(req.body, 'csrf') ?? '', challenge.csrf)) return res.sendStatus(403);
    pages.delete(digest!);
    const time = now();
    const key = network(req);
    const decision = core.transaction(() => {
      if (core.lockedUntil(key) > time) return 'locked';
      const code = val(req.body, 'code') ?? '';
      const password = val(req.body, 'master') ?? '';
      const masterOK = !auth.requireMasterPassword || verifyMasterPassword(password, auth.masterPasswordHash);
      if (!masterOK || !core.consumeTotp(matchedTotpSteps(auth.totpSecret, code, time))) {
        return core.recordFailure(key, time) > time ? 'locked' : 'invalid';
      }
      core.clearFailures(key);
      return 'allowed';
    });
    const { loginAccount, uploadId, downloadId, receiptId, showPolicy } = challenge;
    const intent = { loginAccount, uploadId, downloadId, receiptId, showPolicy };
    if (decision === 'locked') return loginForm(req, res, intent, '失败次数较多，请等 15 分钟。', 429);
    if (decision === 'invalid') return loginForm(req, res, intent, '动态码错误、已失效或已经用过。', 401);
    if (sessions.size >= 40) return res.sendStatus(429);
    const sid = newToken();
    const accountId = (downloadId ? downloadOwner(downloadId)?.account.id : uploadId ? uploadOwner(uploadId)?.account.id : loginAccount)
      ?? accounts.primary.id;
    sessions.set(sha256(sid), { csrf: newToken(), accountId, accountRevision: 0, eventView: newToken(18), expires: time + sessionLifetime,
      streams: 0, streamEnds: new Set() });
    res.clearCookie(challengeCookie, options);
    res.cookie(sidCookie, sid, { ...options, maxAge: sessionLifetime });
    if (receiptId) return res.redirect(303, receiptPath(receiptId));
    if (showPolicy) return res.redirect(303, policyPath);
    return res.redirect(303, downloadId ? downloadPath(downloadId) : uploadId ? uploadPath(uploadId) : path + (loginAccount ? '#login' : ''));
  });

  function downloadError(res: Response, status: number, message: string) {
    return res.status(status).type('html').send(doc('下载微信附件', '<h1>下载微信附件</h1><section><p role="alert">'
      + escape(message) + '</p></section><a href="' + path + '">回到微信管理</a>'));
  }
  const unavailableDownload = '下载入口已失效，或当前账号无权查看这份附件。';

  function reviewDownload(req: Request, res: Response, session: Session | undefined) {
    const id = val(req.query, 'download');
    if (!id || !draftId.test(id) || Object.hasOwn(req.query, 'login')) return downloadError(res, 404, unavailableDownload);
    if (!session) return loginForm(req, res, { downloadId: id });
    const owner = downloadOwner(id);
    if (!owner) return downloadError(res, 404, unavailableDownload);
    const { account, target } = owner;
    if (account.id !== session.accountId) return chooseAttachmentAccount(res, session, account, 'download', id);
    const chatgpt = Boolean(target.chatMime);
    const count = target.files.length;
    const needsDownload = target.files.some(file => file.requiresDownload);
    const browserApproval = needsDownload && !chatgpt;
    const title = target.context ? '批准附件加入 ChatGPT 对话'
      : count > 1 ? '批准附件加入 ChatGPT 草稿'
      : target.chatMime === 'application/pdf' ? '批准 PDF 加入 ChatGPT 草稿'
      : chatgpt ? '批准图片加入 ChatGPT 草稿' : browserApproval ? '批准下载微信附件' : '下载微信附件';
    const describe = (file: (typeof target.files)[number]) => {
      const size = file.byteLength >= 1024 * 1024 ? (file.byteLength / 1024 / 1024).toFixed(1) + ' MiB'
        : Math.ceil(file.byteLength / 1024) + ' KiB';
      return '<dl><dt>文件</dt><dd>' + escape(file.name ?? '微信附件') + '</dd><dt>来源会话</dt><dd><code>'
        + escape(file.chatId) + '</code></dd><dt>' + (file.requiresDownload ? '原生下载大小上限'
          : file.officeImageIndex || file.pdfPages || file.videoStartSeconds !== undefined || file.stickerPreview ? '源文件大小' : '大小') + '</dt><dd>' + size + '</dd>'
        + (file.requiresDownload ? '<dt>准备方式</dt><dd>批准后按需从原生微信下载</dd>' : '')
        + (file.oneTimeDownload ? '<dt>下载权限</dt><dd>只批准这条消息中的这一份附件</dd>' : '')
        + (file.officeImageIndex ? '<dt>交给 ChatGPT</dt><dd>第 ' + file.officeImageIndex + ' 张内嵌图片的 JPEG 预览</dd>' : '')
        + (file.thumbnail ? '<dt>交给 ChatGPT</dt><dd>原生微信缩略图</dd>' : '')
        + (file.nativePreview ? '<dt>交给 ChatGPT</dt><dd>WXGF 原生静态预览，单张画面</dd>' : '')
        + (file.standardImage ? '<dt>' + (chatgpt ? '交给 ChatGPT' : '图片版本') + '</dt><dd>微信高清标准图</dd>' : '')
        + (file.pendingSticker ? '<dt>交给 ChatGPT</dt><dd>表情静态图或最多四张动画采样帧。WXGF 可用时交付原生静态预览</dd>' : '')
        + (file.stickerPreview ? '<dt>交给 ChatGPT</dt><dd>最多四张表情采样帧及原时间顺序</dd>' : '')
        + (file.speech ? '<dt>交给 ChatGPT</dt><dd>本机语音转录文字，从第 ' + (file.speech.speechStartSeconds ?? 0)
          + ' 秒起最多 45 秒</dd>' : '')
        + (file.videoStartSeconds === undefined ? '' : '<dt>交给 ChatGPT</dt><dd>从第 ' + file.videoStartSeconds
          + ' 秒起最多 45 秒内的代表帧和内嵌字幕</dd>')
        + (file.pdfPages ? '<dt>交给 ChatGPT</dt><dd>PDF 第 ' + file.pdfPages.first + (file.pdfPages.count === 1 ? ''
          : ' 至 ' + (file.pdfPages.first + file.pdfPages.count - 1)) + ' 页的页面图片</dd>' : '') + '</dl>'
        + (count > 1 || file.requiresDownload ? '<details><summary>消息与附件编号</summary><dl><dt>消息</dt><dd><code>' + escape(file.messageId)
          + '</code></dd><dt>附件</dt><dd><code>' + escape(file.assetId) + '</code></dd></dl></details>' : '');
    };
    const shownFiles = count === 1 ? describe(target.files[0]!)
      : '<ol>' + target.files.map(file => '<li>' + describe(file) + '</li>').join('') + '</ol>';
    const button = browserApproval ? target.approved ? '检查进度并领取原件' : '批准下载这份附件'
      : needsDownload ? '批准所选附件的下载和分享'
        : count > 1 ? '批准这 ' + count + ' 份附件' : chatgpt ? '批准这份附件' : '确认下载';
    const form = '<form method="post" action="' + downloadPath(id) + '">' + input('csrf', session.csrf) + input('account', account.id)
      + (chatgpt ? input('decision', 'share_chatgpt') : browserApproval ? input('decision', 'download_original') : '')
      + '<button class="primary">' + button + '</button></form>';
    const confirm = target.approved && chatgpt ? '<p role="status">已批准。请回到 ChatGPT，点击卡片上的「'
      + (target.context ? '加入当前对话' : '加入当前草稿') + '」。' + (needsDownload ? '卡片会核对原生下载进度。' : '') + '</p>'
      : (target.approved && browserApproval ? '<p role="status">已批准。可回到发起请求的客户端，用原来的附件编号查看进度或继续读取。</p>' : '') + form;
    const body = '<h1>' + title + '</h1><section><dl><dt>微信账号</dt><dd>' + escape(account.label)
      + '</dd><dt>有效期</dt><dd>' + formatted(target.expires) + '</dd></dl>' + shownFiles
      + (needsDownload ? '<p>这次授权只适用于页面列出的附件。下载完成并通过校验后，可从' + (chatgpt ? '同一张卡片' : '管理页') + '领取。</p>' : '')
      + (chatgpt ? '<p>批准后，页面所列附件可由当前关联的 ChatGPT 一次性读取。云端附件按 ChatGPT 的文件规则保留。</p>' : '')
      + confirm + '</section>'
      + '<a href="' + path + '">回到微信管理</a>';
    return res.type('html').send(doc(title, body));
  }

  function responseLifetime(res: Response, release?: () => void) {
    const controller = new AbortController();
    const done = () => {
      res.off('finish', done);
      res.off('close', done);
      release?.();
      controller.abort();
    };
    res.once('finish', done);
    res.once('close', done);
    return controller.signal;
  }

  function beginDownload(res: Response) {
    if (activeDownloads >= 2) return;
    activeDownloads++;
    return responseLifetime(res, () => { activeDownloads--; });
  }

  async function sendDownload(req: Request, res: Response, selected: Selection) {
    const id = val(req.query, 'download');
    const wechat = wechatByAccount.get(selected.account.id);
    const target = id && draftId.test(id) && wechat?.mediaDownloadDetails(selected.account, id);
    if (!id || !wechat || !target || Object.hasOwn(req.query, 'login')) {
      return downloadError(res, 404, unavailableDownload);
    }
    const revision = selected.session.accountRevision;
    const sessionKey = sha256(cookie(req, sidCookie) ?? '');
    const ownerActive = () => sessions.get(sessionKey) === selected.session && selected.session.expires > now()
      && selected.session.accountId === selected.account.id
      && selected.session.accountRevision === revision;
    const browserApproval = !target.chatMime && target.files.some(file => file.requiresDownload);
    const decision = target.chatMime ? 'share_chatgpt' : browserApproval ? 'download_original' : undefined;
    if (decision && val(req.body, 'decision') !== decision) return downloadError(res, 400, '请从审批页面明确确认。');
    if (target.chatMime || browserApproval && !target.approved) {
      const approved = await wechat.approveMediaDownload(selected.account, id, ownerActive, responseLifetime(res));
      if (res.destroyed) return;
      if (!approved) return downloadError(res, 409, unavailableDownload);
      return res.redirect(303, downloadPath(id));
    }
    const signal = beginDownload(res);
    if (!signal) return downloadError(res.set('Retry-After', '3'), 429, '已有附件正在下载，请稍后重试。');
    const file = await wechat.prepareMediaDownload(selected.account, id, signal, ownerActive);
    if (res.destroyed) return;
    if (!ownerActive()) return downloadError(res, 401, '管理会话已变化，请重新打开下载入口。');
    if ('error' in file) {
      switch (file.error) {
        case 'media_download_pending': return res.status(202).set('Retry-After', '3').type('html').send(doc('微信正在准备附件',
          '<h1>微信正在准备附件</h1><p>可以稍后回来领取，或在发起请求的客户端继续读取。</p><a href="' + downloadPath(id) + '">回到附件页</a>'));
        case 'media_download_login_required': return res.status(409).type('html').send(doc('等待微信连接',
          '<h1>微信尚未恢复连接</h1><p>恢复后可继续领取这份已批准的附件。</p><a href="' + path
          + '/login">查看微信登录状态</a> · <a href="' + downloadPath(id) + '">回到附件页</a>'));
        case 'media_download_expired': return downloadError(res, 410, '微信附件已过期。');
        case 'media_download_failed': return downloadError(res, 409, '原生微信未能完成下载。');
        case 'media_download_unsupported': return downloadError(res, 422, '原生微信不支持下载这份附件。');
        case 'media_download_unverified': return downloadError(res, 409, '暂时无法核对原生下载回执，可回到客户端查看已有缓存。');
        case 'media_download_rate_limited': {
          const retryAfter = file.retryAt === undefined ? 60 : Math.max(1, Math.ceil((file.retryAt - now()) / 1000));
          return res.status(429).set('Retry-After', String(retryAfter)).type('html').send(doc('微信下载次数已达上限',
            '<h1>微信下载次数已达上限</h1><p>请稍后从同一个已批准的入口继续领取。</p><a href="' + downloadPath(id) + '">回到附件页</a>'));
        }
        case 'download_in_progress': return downloadError(res, 409, '这个附件正在下载。');
        case 'cache_changed': return downloadError(res, 409, '原生缓存已变化，请请求新的下载入口。');
        case 'unsafe_attachment': return downloadError(res, 422, '文件格式或内容未通过安全检查。');
        case 'pdf_check_unavailable': return downloadError(res, 503, '本机的 PDF 检查暂不可用。');
        case 'pdf_check_busy': return downloadError(res.set('Retry-After', '3'), 503, '本机正在处理另一份 PDF，请稍后重试。');
        case 'pdf_page_out_of_range': return downloadError(res, 422, '指定的页码超过 PDF 的总页数。');
        case 'office_check_unavailable': return downloadError(res, 503, '本机的 Office 检查暂不可用。');
        case 'office_image_unavailable': return downloadError(res, 422, '这张 Office 内嵌图片暂不可读。');
        case 'sticker_preview_unavailable': return downloadError(res, 422, '原生表情暂时无法取样。');
        case 'sticker_preview_busy': return downloadError(res, 503, '本机媒体处理忙，请稍后重试。');
        case 'session_changed': return downloadError(res, 401, '管理会话已变化，请重新打开下载入口。');
        case 'download_unavailable': return downloadError(res, 404, unavailableDownload);
        default: return downloadError(res, 409, unavailableDownload);
      }
    }
    return res.attachment(file.name).set({ 'Content-Type': 'application/octet-stream', 'Content-Length': String(file.bytes.length),
      'Cross-Origin-Resource-Policy': 'same-origin', 'X-Accel-Buffering': 'no' }).end(file.bytes);
  }

  router.get(['/', ''], async (req, res) => {
    const session = authSession(req);
    if (Object.hasOwn(req.query, 'download')) return reviewDownload(req, res, session);
    const handoff = loginAccount(req);
    const showPolicy = val(req.query, 'policy') === '1';
    if (!session) return loginForm(req, res, { loginAccount: handoff, showPolicy });
    const account = accounts.entries.get(session.accountId)!;
    if (Object.hasOwn(req.query, 'recalls')) {
      if (val(req.query, 'recalls') !== '1' || val(req.query, 'view') !== session.eventView) return res.sendStatus(404);
      const page = account.vault.retainedPage({ limit: 10, cursor: val(req.query, 'cursor') }, now(), 'recalled');
      if (!page) return res.status(400).type('html').send(doc('撤回消息', '<h1>撤回消息</h1><p>分页已失效。</p>'
        + '<a href="' + path + '">返回管理页</a>'));
      const body = '<header><h1>撤回消息</h1><a href="' + path + '">返回管理页</a></header>'
        + '<p>这里只显示已授权会话在撤回前保存的本机正文，沿用原留存期限。</p>'
        + (page.items.length ? page.items.map(item => '<section><p><code>' + escape(item.threadId) + '</code> · 撤回于 '
          + formatted(item.recalledAt) + '</p>' + (item.body ? '<pre>' + escape(item.body) + '</pre>' : '<p>没有已保存的正文。</p>')
          + '</section>').join('') : '<p>本页没有可查看的撤回复本。</p>')
        + (page.nextCursor ? '<a href="' + escape(path + '?' + new URLSearchParams({ recalls: '1', view: session.eventView,
          cursor: page.nextCursor })) + '">下一页</a>' : '');
      return res.type('html').send(doc('撤回消息', body));
    }
    const revision = session.accountRevision;
    const [attempt, autoDownloadLimit] = await Promise.all([login.status(account), account.nativeAutoDownloadLimit()]);
    if (authSession(req) !== session || session.accountRevision !== revision) return res.sendStatus(401);
    const status = val(req.query, 'status');
    const notice = status && Object.hasOwn(feedback, status) ? feedback[status] : undefined;
    const nonce = newToken(18);
    res.set('Content-Security-Policy', portalCsp + "; connect-src 'self'; script-src 'nonce-" + nonce + "'");
    return res.type('html').send(dashboard(account, session, autoDownloadLimit, nonce, attempt, notice,
      handoff ? accounts.entries.get(handoff) : undefined, showPolicy));
  });

  router.post(['/', ''], parse, async (req, res) => {
    const selected = writeContext(req, res);
    if (!selected) return;
    if (Object.hasOwn(req.query, 'download')) return sendDownload(req, res, selected);
    const accountId = val(req.body, 'selectAccount');
    if (!accountId || !accounts.entries.has(accountId)) return res.sendStatus(404);
    if (selected.session.accountId !== accountId) {
      for (const close of selected.session.streamEnds) close();
      selected.session.accountId = accountId;
      selected.session.accountRevision++;
      selected.session.eventView = newToken(18);
      selected.session.directReview = undefined;
    }
    const upload = val(req.body, 'upload');
    if (upload && draftId.test(upload) && wechatByAccount.get(accountId)?.uploadDraft(accounts.entries.get(accountId)!, upload)) {
      return res.redirect(303, uploadPath(upload));
    }
    const download = val(req.body, 'download');
    if (download && draftId.test(download) && wechatByAccount.get(accountId)?.mediaDownloadDetails(accounts.entries.get(accountId)!, download)) {
      return res.redirect(303, downloadPath(download));
    }
    return redirect(res);
  });

  function policyPage(res: Response, title: string, body: string, status = 200) {
    const back = '<p><a href="' + policyPath + '">回到会话白名单</a></p>';
    return res.status(status).type('html').send(doc(title, '<h1>' + escape(title) + '</h1>' + body + back));
  }

  function lookupResults(res: Response, selected: Selection, source: ChatCatalog, query: string,
    { items, nextCursor }: { items: PolicyChat[]; nextCursor?: string }) {
    const hidden = policyFields(selected.session) + input('catalog', source);
    const results = items.map(chat => '<form method="post" action="' + path + '/policy">' + hidden + input('chatId', chat.id)
      + '<p><bdi class="chat-label">' + escape(chat.label) + '</bdi> · ' + chat.kind + '</p>'
      + '<p class="small"><code>' + escape(chat.id) + '</code></p>'
      + '<button name="action" value="review">配置会话权限</button></form>').join('<hr>');
    const next = nextCursor ? '<form method="post" action="' + path + '/policy">' + hidden + input('query', query)
      + input('cursor', nextCursor) + '<button name="action" value="find">下一页</button></form>' : '';
    return policyPage(res, '查找微信会话', '<section><p>' + escape(selected.account.label) + '</p>'
      + policySearch(selected.session, source, query) + '</section><section aria-label="搜索结果">'
      + (results || '<p>这页没有符合条件的会话。</p>') + next + '</section>');
  }

  router.post('/policy', parsePolicy, async (req, res) => {
    const selected = writeContext(req, res);
    if (!selected) return;
    const { account, session } = selected;
    const action = val(req.body, 'action');
    const view = val(req.body, 'view');
    const lookup = action === 'find' || action === 'review';
    const revokeDirect = action === 'revoke_direct';
    if ((lookup || action === 'confirm_direct' || revokeDirect || Object.hasOwn(req.body, 'view')) && view !== session.eventView) {
      return policyPage(res, '管理账号已变化', '<p>请从当前账号的白名单重新打开。</p>', 409);
    }
    if (action === 'confirm_direct') {
      const review = session.directReview;
      const expired = () => policyPage(res, '确认已失效', '<p>请重新打开会话并选择长期授权。</p>', 409);
      if (!review || val(req.body, 'directTicket') !== review.ticket || now() >= review.expires) return expired();
      const signal = responseLifetime(res);
      let target: PolicyChat;
      try { target = await account.policyChat(review.catalog, review.target.id, signal); }
      catch {
        if (signal.aborted) return;
        if (session.directReview === review) session.directReview = undefined;
        return policyPage(res, '暂时无法核对收件会话', '<p>请在微信在线时从会话列表重新选择。</p>', 409);
      }
      if (signal.aborted) return;
      if (authSession(req) !== session || view !== session.eventView || session.directReview !== review || now() >= review.expires) return expired();
      session.directReview = undefined;
      if (target.label !== review.target.label || target.kind !== review.target.kind) {
        return policyPage(res, '收件会话资料已更新', '<p>请重新核对会话后确认授权。</p>', 409);
      }
      const existing = account.vault.rule(target.id);
      if (review.stamp !== policyStamp(existing, account.vault.sendBlocked(target.id)) || (!existing && account.vault.rules().length >= 200)) {
        return policyPage(res, '会话权限已更新', '<p>请重新核对会话后保存。</p>', 409);
      }
      account.vault.setPermissions(target.id, { listen: review.listen, retain: review.retain, send: true }, now(), true);
      return redirect(res, 'direct_granted');
    }
    const chat = chatIdSchema.safeParse(val(req.body, 'chatId'));
    if (lookup) {
      const catalog = val(req.body, 'catalog') as ChatCatalog | undefined;
      const query = (val(req.body, 'query') ?? '').trim();
      const cursor = val(req.body, 'cursor');
      if (!catalog || !Object.hasOwn(chatCatalogs, catalog) || Buffer.byteLength(query) > 256 || (cursor && Buffer.byteLength(cursor) > 8192)) {
        return res.sendStatus(400);
      }
      const signal = responseLifetime(res);
      const active = () => authSession(req) === session && view === session.eventView;
      try {
        if (action === 'find') {
          const matches = await account.policyChatPage(catalog, query, cursor, signal);
          if (!active()) return res.sendStatus(401);
          return lookupResults(res, selected, catalog, query, matches);
        }
        if (!chat.success) return res.sendStatus(400);
        const target = await account.policyChat(catalog, chat.data, signal);
        if (!active()) return res.sendStatus(401);
        const current = account.vault.rule(target.id);
        const blocked = account.vault.sendBlocked(target.id);
        return policyPage(res, '配置会话权限', '<section><p>' + escape(account.label) + '</p><p><bdi class="chat-label">'
          + escape(target.label) + '</bdi> · ' + target.kind + '</p><p><code>' + escape(target.id) + '</code></p>'
          + '<form method="post" action="' + path + '/policy">' + policyFields(session) + input('chatId', target.id)
          + input('ruleStamp', policyStamp(current, blocked)) + policyFlags(current, blocked)
          + '<button class="primary" name="action" value="save">保存三项权限</button></form></section>');
      } catch (error) {
        if (signal.aborted) return;
        if (!active()) return res.sendStatus(401);
        const status = error instanceof WxApiError ? error.status : 503;
        if (status === 404) return policyPage(res, '找不到该会话', '<p>请回到白名单重新查找。</p>', 404);
        if (status === 409) return policyPage(res, '会话列表已更新', '<p>请从第一页重新查找。</p>', 409);
        return policyPage(res, '暂时无法查找会话', '<p>请在微信在线后重试。</p>', 503);
      }
    }
    if (!chat.success || (!revokeDirect && action !== undefined && action !== 'save' && action !== 'remove')) return res.sendStatus(400);
    const existing = account.vault.rule(chat.data);
    const stamp = val(req.body, 'ruleStamp');
    if ((revokeDirect || Object.hasOwn(req.body, 'ruleStamp')) && stamp !== policyStamp(existing, account.vault.sendBlocked(chat.data))) {
      return policyPage(res, '会话权限已更新', '<p>请重新打开该会话，核对当前权限后再保存。</p>', 409);
    }
    if (revokeDirect) {
      if (!account.vault.revokeDirectSend(chat.data, now())) {
        return policyPage(res, '长期发送授权已失效', '<p>请重新打开白名单查看当前权限。</p>', 409);
      }
      session.directReview = undefined;
      return redirect(res, 'direct_revoked');
    }
    if (!existing && account.vault.rules().length >= 200) return res.sendStatus(429);
    const remove = action === 'remove';
    const mode = remove ? 'disabled' : val(req.body, 'sendMode') ?? (val(req.body, 'send') === 'on' ? 'approval' : 'disabled');
    if (!sendModes.some(value => value === mode)) return res.sendStatus(400);
    const flags = {
      listen: !remove && val(req.body, 'listen') === 'on',
      retain: !remove && val(req.body, 'retain') === 'on',
      send: mode !== 'disabled',
    };
    if (mode === 'direct' && ruleSendMode(existing) !== 'direct') {
      if (view !== session.eventView || !wechatByAccount.get(account.id)?.resource.wechat?.sendScope) return res.sendStatus(403);
      session.directReview = undefined;
      const signal = responseLifetime(res);
      const active = () => authSession(req) === session && view === session.eventView;
      const original = policyStamp(existing, account.vault.sendBlocked(chat.data));
      try {
        let catalog: ChatCatalog = 'recent';
        let target: PolicyChat;
        try { target = await account.policyChat(catalog, chat.data, signal); }
        catch (error) {
          if (!(error instanceof WxApiError) || error.status !== 404) throw error;
          catalog = chat.data.endsWith('@chatroom') ? 'groups' : 'contacts';
          target = await account.policyChat(catalog, chat.data, signal);
        }
        if (!active()) return res.sendStatus(401);
        if (original !== policyStamp(account.vault.rule(chat.data), account.vault.sendBlocked(chat.data))) {
          return policyPage(res, '会话权限已更新', '<p>请重新核对会话后保存。</p>', 409);
        }
        const ticket = newToken(18);
        session.directReview = { target, catalog, ticket, stamp: original, expires: now() + 2 * 60_000,
          listen: flags.listen, retain: flags.retain };
        return policyPage(res, '确认长期发送授权', '<section><p>' + escape(account.label) + '</p><p><bdi class="chat-label">'
          + escape(target.label) + '</bdi> · ' + target.kind + '</p><p><code>' + escape(target.id) + '</code></p>'
          + '<p>已获得发送权限的客户端以后可以直接向这个会话发送普通文本。客户端的操作确认仍然有效。附件、引用回复和批量发送仍需逐条审批。</p>'
          + '<p>你可以随时改回逐条审批或禁止发送。选择禁止发送时，该会话的未发送草稿会失效。</p>'
          + '<form method="post" action="' + path + '/policy">' + policyFields(session) + input('directTicket', ticket)
          + '<button class="primary" name="action" value="confirm_direct">确认长期授权</button></form></section>');
      } catch (error) {
        if (signal.aborted) return;
        if (!active()) return res.sendStatus(401);
        const missing = error instanceof WxApiError && error.status === 404;
        return policyPage(res, '暂时无法核对收件会话', '<p>请在微信在线时从会话列表重新选择。</p>', missing ? 404 : 503);
      }
    }
    session.directReview = undefined;
    account.vault.setPermissions(chat.data, flags, now(), mode === 'direct');
    return redirect(res, 'policy_saved');
  });

  function uploadUnavailable(res: Response, status = 404) {
    return res.status(status).type('html').send(doc('上传附件', '<h1>上传请求已失效</h1><p>在微信管理页查看发送草稿。</p>'
      + '<a href="' + path + '">回到微信管理</a>'));
  }

  function showUpload(res: Response, selected: Selection, id: string, target: { chatId: string; expires: number },
    message = '', status = 200) {
    const body = '<h1>为微信发送草稿选文件</h1><section><dl><dt>微信账号</dt><dd>' + escape(selected.account.label)
      + '</dd><dt>目标会话</dt><dd><code>' + escape(target.chatId) + '</code></dd><dt>截止时间</dt><dd>'
      + formatted(target.expires) + '</dd></dl>'
      + (message ? '<p role="alert" class="notice">' + escape(message) + '</p>' : '')
      + '<form method="post" enctype="multipart/form-data" action="' + uploadPath(id) + '">'
      + input('csrf', selected.session.csrf) + input('account', selected.account.id)
      + '<label>选择附件<input name="file" type="file" accept="' + attachmentMimes.join(',') + '" required></label>'
      + '<p class="small muted">PNG、JPEG 最大约 25 MiB，TXT、PDF 最大 32 MiB，DOCX、XLSX 最大 8 MiB。上传后请核对草稿并确认发送。</p>'
      + '<button class="primary">上传到草稿</button></form></section><a href="' + path + '">回到微信管理</a>';
    return res.status(status).type('html').send(doc('上传附件', body));
  }

  async function showSendReceipt(req: Request, res: Response) {
    const id = val(req.query, 'receipt');
    if (!id || !draftId.test(id) || Object.hasOwn(req.query, 'upload') || Object.hasOwn(req.query, 'attachment')) {
      return res.sendStatus(404);
    }
    const session = authSession(req);
    if (!session) return loginForm(req, res, { receiptId: id });
    const account = accounts.entries.get(session.accountId);
    if (!account) return res.sendStatus(403);
    if (!core.allowRequest('manage-receipt:' + sha256(cookie(req, sidCookie)!), 30, 60_000, now())) return res.sendStatus(429);
    const revision = session.accountRevision;
    const signal = responseLifetime(res);
    const receipt = await wechatByAccount.get(account.id)?.ownerSendReceipt(account, id, signal);
    if (signal.aborted) return;
    if (authSession(req) !== session || session.accountRevision !== revision) return res.sendStatus(401);

    const back = '<p><a href="' + path + '#receipts">回到微信管理</a></p>';
    if (!receipt) {
      return res.status(404).type('html').send(doc('发送回执', '<h1>找不到这份回执</h1>'
        + '<p>请确认管理页选中了发起发送的账号。回执保留 24 小时。</p>' + back));
    }
    const result = receipt.result;
    const nativeState = val(result, 'state');
    const error = val(result, 'error');
    const state = error === 'send_authorization_revoked' ? '已撤销发送授权'
      : receipt.state === 'denied' ? '已拒绝发送' : receipt.deliveryStatus === 'sent' ? '微信确认已发送' : receiptStates.get(nativeState ?? '')
        ?? (error === 'send_outcome_unknown' ? '受理状态待核对' : error ? '发送未受理' : '等待微信回执');
    const phase = receiptPhases.get(val(result, 'phase') ?? '');
    const note = val(result, 'message');
    const retryAt = Date.parse(val(result, 'retryAt') ?? '');
    const { completedBytes, totalBytes } = result;
    const progress = typeof completedBytes === 'number' && typeof totalBytes === 'number'
      && Number.isSafeInteger(completedBytes) && Number.isSafeInteger(totalBytes)
      && totalBytes > 0 && completedBytes >= 0 && completedBytes <= totalBytes
      ? '<p>已传输 ' + completedBytes.toLocaleString('zh-CN') + ' / ' + totalBytes.toLocaleString('zh-CN')
        + ' 字节</p><progress aria-label="附件传输进度" value="' + completedBytes + '" max="' + totalBytes + '"></progress>' : '';
    const body = '<h1>发送回执</h1><section><dl><dt>当前账号</dt><dd>' + escape(account.label)
      + '</dd><dt>发送方式</dt><dd>' + (receipt.authorizationMode === 'direct' ? '长期授权' : '逐条审批')
      + '</dd><dt>微信状态</dt><dd>' + escape(state) + '</dd>'
      + (phase ? '<dt>传输阶段</dt><dd>' + escape(phase) + '</dd>' : '')
      + (Number.isFinite(retryAt) ? '<dt>最早可重试时间</dt><dd>' + formatted(retryAt) + '</dd>' : '')
      + '<dt>回执保留至</dt><dd>' + formatted(receipt.expiresAt) + '</dd></dl>' + progress
      + (note ? '<p role="status">' + escape(note) + '</p>' : '')
      + (nativeState === 'accepted' || nativeState === 'succeeded' ? '<p>实际送达可在微信会话中核对。</p>' : '')
      + '<p><a href="' + receiptPath(id) + '">刷新回执</a></p></section>' + back;
    return res.type('html').send(doc('发送回执', body));
  }

  router.get('/send', (req, res) => {
    if (Object.hasOwn(req.query, 'receipt')) return showSendReceipt(req, res);
    if (Object.hasOwn(req.query, 'upload')) {
      const id = val(req.query, 'upload');
      if (!id || !draftId.test(id) || Object.hasOwn(req.query, 'attachment')) return uploadUnavailable(res);
      const session = authSession(req);
      if (!session) return loginForm(req, res, { uploadId: id });
      const owner = uploadOwner(id);
      if (!owner) return uploadUnavailable(res);
      const { account, target } = owner;
      if (account.id !== session.accountId) return chooseAttachmentAccount(res, session, account, 'upload', id);
      return showUpload(res, { session, account }, id, target);
    }
    const selected = context(req, res);
    if (!selected) return;
    const id = val(req.query, 'attachment');
    if (!id || !draftId.test(id)) return res.sendStatus(404);
    if (!beginDownload(res)) return res.set('Retry-After', '3').sendStatus(429);
    const preview = wechatByAccount.get(selected.account.id)?.previewDraftAttachment(selected.account, id);
    if (!preview) return res.sendStatus(404);
    const { file, bytes } = preview;
    return res.attachment(file.name).set({ 'Content-Type': file.mime, 'Content-Length': String(bytes.length),
      'Cross-Origin-Resource-Policy': 'same-origin', 'X-Accel-Buffering': 'no' }).end(bytes);
  });

  router.post('/send', (req, res, next) => {
    if (!Object.hasOwn(req.query, 'upload')) return next('route');
    const selected = context(req, res);
    if (!selected) return;
    if (req.get('origin') !== config.publicOrigin) return res.sendStatus(403);
    const id = val(req.query, 'upload');
    if (!id || !draftId.test(id) || Object.hasOwn(req.query, 'attachment')) return uploadUnavailable(res);
    const target = wechatByAccount.get(selected.account.id)?.uploadDraft(selected.account, id);
    if (!target) return uploadUnavailable(res);
    if (!req.is('multipart/form-data')) return res.sendStatus(415);
    if (!core.allowRequest('manage-upload:' + sha256(cookie(req, sidCookie)!), 12, 60_000, now())) return res.sendStatus(429);
    if (Number(req.get('content-length')) > maxBrowserAttachmentRequestBytes) {
      return showUpload(res, selected, id, target, '文件超出上传上限。', 413);
    }
    if (activeUpload) return showUpload(res.set('Retry-After', '3'), selected, id, target, '已有附件正在上传，请稍后重试。', 429);
    activeUpload = true;
    const signal = responseLifetime(res, () => { activeUpload = false; });
    uploadSessions.set(res, { selected, revision: selected.session.accountRevision, signal });
    next();
  }, parseAttachment, async (req, res) => {
    const upload = uploadSessions.get(res);
    if (!upload || upload.signal.aborted) return;
    const ownerActive = () => authSession(req) === upload.selected.session
      && upload.selected.session.accountId === upload.selected.account.id
      && upload.selected.session.accountRevision === upload.revision && !upload.signal.aborted;
    if (!ownerActive()) return res.sendStatus(401);
    if (!Buffer.isBuffer(req.body)) return res.sendStatus(400);
    let fields: FormData;
    try {
      const headers = { 'Content-Type': req.get('content-type')! };
      const body = new Response(Uint8Array.from(req.body), { headers });
      req.body = undefined;
      fields = await body.formData();
    } catch { return res.sendStatus(400); }
    const files = fields.getAll('file');
    const file = files[0];
    if (!file || typeof file === 'string' || files.length !== 1 || fields.getAll('csrf').length !== 1
      || fields.getAll('account').length !== 1 || [...fields.keys()].length !== 3) return res.sendStatus(400);
    const selected = writeContext(req, res, { account: fields.get('account'), csrf: fields.get('csrf') });
    if (!selected) return;
    const id = val(req.query, 'upload')!;
    const wechat = wechatByAccount.get(selected.account.id);
    const target = wechat?.uploadDraft(selected.account, id);
    if (!target || !wechat) return uploadUnavailable(res);
    const bytes = Buffer.from(await file.arrayBuffer());
    const attachment = browserAttachment(file.name, bytes);
    if (!attachment) return showUpload(res, selected, id, target, '文件类型、内容或大小不符。', 400);
    const inspection = await inspectDocument(attachment.mime, bytes, upload.signal);
    if (inspection && inspection.status !== 'accepted') {
      const name = inspection.format === 'pdf' ? 'PDF' : 'Office';
      if (inspection.status === 'unsafe') return showUpload(res, selected, id, target, `${name} 未通过结构安全检查。`, 422);
      return showUpload(res, selected, id, target, `本机的 ${name} 检查暂不可用。`, 503);
    }
    if (res.destroyed) return;
    if (!ownerActive()) return res.sendStatus(401);
    const result = wechat.attachToDraft(selected.account, id, attachment, bytes);
    if (result === 'draft_missing') return uploadUnavailable(res, 409);
    if (result === 'approval_queue_full') return showUpload(res, selected, id, target, feedback[result], 429);
    return redirect(res, result);
  });

  router.post('/send', parse, async (req, res) => {
    const selected = writeContext(req, res);
    if (!selected) return;
    const id = val(req.body, 'draftId');
    const action = val(req.body, 'action');
    if (!id || !draftId.test(id) || !['approve', 'deny'].includes(action ?? '')) return res.sendStatus(400);
    const wechat = wechatByAccount.get(selected.account.id);
    return redirect(res, wechat ? await wechat.decideDraft(selected.account, id, action === 'approve') : 'draft_missing');
  });

  router.post('/login', parse, async (req, res) => {
    const selected = writeContext(req, res);
    if (!selected) return;
    return res.redirect(303, path + '/login?status=' + await login.prepare(selected.account));
  });

  router.get('/login', async (req, res) => {
    const session = authSession(req);
    if (!session) return loginForm(req, res);
    const account = accounts.entries.get(session.accountId);
    if (!account) return res.sendStatus(403);
    const revision = session.accountRevision;
    const attempt = await login.status(account);
    const native = !attempt && await account.check() ? await account.nativeLoginProgress() : undefined;
    if (authSession(req) !== session || session.accountRevision !== revision) return res.sendStatus(401);
    const status = val(req.query, 'status');
    const notice = status && Object.hasOwn(feedback, status) ? feedback[status] : undefined;
    const connection = !attempt && !native ? account.status().state : undefined;
    const form = '<h1>微信登录</h1><section>'
      + (notice ? '<p class="notice">' + escape(notice) + '</p>' : '')
      + (attempt ? '<p>' + escape(labels[attempt.state] ?? attempt.state) + ' · ' + formatted(attempt.expiresAt) + '</p>' : '')
      + (native ? '<p>' + nativeLoginLabels[native.state] + ' · ' + formatted(native.observedAt) + '</p>' : '')
      + (connection ? '<p>' + escape(labels[connection] ?? connection) + '</p>' : '')
      + (attempt?.qrAvailable ? '<img class="qr" src="' + path + '/qr" alt="微信扫码登录二维码">' : '')
      + (login.config ? '<form method="post" action="' + path + '/login">' + input('csrf', session.csrf)
        + input('account', account.id) + '<button>恢复微信登录</button></form>' : '')
      + '</section><a href="' + path + '">回到微信管理</a>';
    const pending = attempt ? ['preparing', 'awaiting_scan', 'awaiting_approval'].includes(attempt.state) : native?.state === 'awaiting_approval';
    return res.type('html').send(doc('微信登录', form, pending));
  });

  router.get('/qr', async (req, res) => {
    const selected = context(req, res);
    if (!selected) return;
    try {
      const image = await login.qr(selected.account);
      if (authSession(req) !== selected.session || selected.session.accountId !== selected.account.id) return res.sendStatus(401);
      if (image) return res.type('image/png').send(image);
    } catch { /* The QR may have just expired. */ }
    return res.sendStatus(404);
  });

  router.post('/close', parse, (req, res) => {
    const selected = writeContext(req, res);
    if (!selected) return;
    sessions.delete(sha256(cookie(req, sidCookie)!));
    for (const close of selected.session.streamEnds) close();
    res.clearCookie(sidCookie, options);
    return redirect(res);
  });

  router.get('/events', (req, res) => {
    const selected = context(req, res);
    if (!selected) return;
    const { account, session } = selected;
    const origin = req.get('origin');
    if (origin && origin !== config.publicOrigin) return res.sendStatus(403);
    const view = val(req.query, 'view');
    if (Object.hasOwn(req.query, 'view') && view !== session.eventView) return res.status(204).end();
    const rawMultiAccount = !view && accounts.entries.size > 1;
    const lastId = req.get('last-event-id');
    const bound = rawMultiAccount && /^([A-Za-z0-9_-]{24})\.(\d{1,16})$/.exec(lastId ?? '');
    if (bound ? bound[1] !== session.eventView : rawMultiAccount && lastId !== undefined && session.accountRevision > 0) {
      return res.status(204).end();
    }
    const requested = (bound ? bound[2] : lastId) ?? val(req.query, 'after') ?? '0';
    if (!/^\d{1,16}$/.test(requested) || !Number.isSafeInteger(Number(requested))) return res.sendStatus(400);
    if (session.streams >= 2) return res.sendStatus(429);
    let after = Number(requested);
    const prefix = rawMultiAccount ? session.eventView + '.' : '';
    const id = (cursor: number) => 'id: ' + prefix + cursor + '\n';
    session.streams++;
    res.set({ 'Content-Type': 'text/event-stream', 'X-Accel-Buffering': 'no' });
    res.flushHeaders();
    res.write('retry: 3000\n' + id(after) + '\n');
    const stop = () => {
      if (!res.writableEnded && view) res.write('event: stopped\ndata: {}\n\n');
      res.end();
    };
    const tick = () => {
      try {
        const time = now();
        if (session.expires <= time) return stop();
        if (res.writableLength > 64 * 1024) return res.end();
        const page = account.vault.events(after, 30, time);
        for (const event of page.items) res.write(id(event.cursor) + 'data: ' + JSON.stringify(view ? eventSummary(event) : event) + '\n\n');
        if (page.nextCursor > (page.items.at(-1)?.cursor ?? after)) res.write(id(page.nextCursor) + '\n');
        else if (!page.items.length) res.write(': heartbeat\n\n');
        after = page.nextCursor;
      } catch { res.end(); }
    };
    const interval = setInterval(tick, 5000);
    interval.unref();
    session.streamEnds.add(stop);
    res.once('close', () => { clearInterval(interval); session.streams--; session.streamEnds.delete(stop); });
    tick();
  });

  function dashboard(account: WxAccount, session: Session, autoDownloadLimit: number | null, nonce: string, attempt?: LoginStatus,
    notice?: string, handoff?: WxAccount, showPolicy = false) {
    const current = account.status();
    const retention = account.retention();
    const hidden = input('csrf', session.csrf) + input('account', account.id);
    const managed = accounts.entries.size > 1 ? '<form action="' + path + '" method="post">' + hidden
      + '<label for="selectAccount">查看账号</label><select id="selectAccount" name="selectAccount">'
      + [...accounts.entries.values()].map((a) => '<option value="' + escape(a.id)
        + '"' + (a.id === account.id ? ' selected' : '') + '>' + escape(a.label) + '</option>').join('')
      + '</select><button>切换管理账号</button></form>' : '';
    const fields = [['客户端', labels[current.state] ?? current.state], ['账号', current.label], ['账号 ID', current.accountId],
      ['登录状态', current.authenticated ? '已登录' : '待确认或离线'], ['最近在线', formatted(current.lastSuccessAt)],
      ['监听规则', current.listenRules + ' 条'], ['异常规则', current.invalidRules + ' 条'],
      ['待补收消息', current.pendingMessageReads + ' 条'],
      ['外部通知', notificationLabels[current.notifications.state]]];
    const wechat = wechatByAccount.get(account.id);
    const eventStatus = wechat?.eventWebhooks?.status();
    const modeLabel = !eventStatus ? '未启用' : eventStatus.mode === 'configured' ? '已配置回调' : '等待配置回调';
    fields.push(['ChatGPT 事件推送', modeLabel], ['普通 Chat', '通过事件游标查询新增消息']);
    if (eventStatus) {
      const statusLabels = { accepted: '已受理', retrying: '等待重试', failed: '投递失败' };
      fields.push(['MCP 事件订阅', eventStatus.active + ' 条']);
      if (eventStatus.lastDelivery) fields.push(['最近事件投递', statusLabels[eventStatus.lastDelivery] + ' · ' + formatted(eventStatus.time)]);
    }
    const resource = wechat?.resource;
    if (resource) fields.push(['MCP 地址', resource.url], ['OAuth 服务名', resource.label],
      ['远程发送', resource.wechat?.sendScope ? '遵循每个会话的发送权限' : '关闭']);
    const status = '<section><h2>连接状态</h2><dl>' + fields.map(([key, value]) => '<dt>' + key + '</dt><dd>' + escape(value) + '</dd>').join('')
      + '</dl>' + managed + '<a href="' + path + '">刷新状态</a></section>';
    const scan = '<section id="login"><h2>扫码登录</h2>'
      + (attempt ? '<p>' + escape(labels[attempt.state] ?? attempt.state) + ' · ' + formatted(attempt.expiresAt) + '</p>' : '')
      + (attempt?.qrAvailable ? '<img class="qr" src="' + path + '/qr" alt="微信扫码登录二维码">' : '')
      + (login.automaticPreparationPaused(account) ? '<p>本次掉线只自动尝试一次。需要重试时，可在聊天发起或在这里准备二维码。</p>' : '')
      + (login.config ? '<form method="post" action="' + path + '/login">' + hidden + '<button>'
        + (attempt?.state === 'qr_expired' ? '重新准备二维码' : '恢复微信登录') + '</button></form>'
        : '<p class="muted">登录代理尚未配置。</p><a href="' + path + '/login">查看微信登录状态</a>') + '</section>';
    const policy = policyFields(session);
    const policyOpen = showPolicy || [feedback.policy_saved, feedback.direct_granted, feedback.direct_revoked].includes(notice ?? '');
    const rules = '<details id="policy"' + (policyOpen ? ' open' : '') + '><summary>会话白名单</summary>'
      + (account === accounts.primary ? '<p>ChatGPT 和你信任的文字客户端可对未设置权限的收件人申请单条普通文本。核对收件人和正文后，回复「确认发送」只发这一条。ChatGPT 请在卡片内输入或点同名按钮。</p>' : '')
      + '<p>长期授权允许该会话直接发送普通文本。选择禁止发送或撤销全部会阻止新申请，并作废待审批草稿。</p>'
      + policySearch(session) + '<details><summary>手动输入会话 ID</summary><form method="post" action="' + path + '/policy">' + policy
      + '<label>会话 ID<input name="chatId" maxlength="256" required></label>'
      + policyFlags() + '<button class="primary">保存三项权限</button></form></details>'
      + account.vault.rules().map((rule) => '<hr><form method="post" action="' + path + '/policy">'
        + policy + input('chatId', rule.chatId) + input('ruleStamp', policyStamp(rule)) + '<p><code>' + escape(rule.chatId) + '</code>'
        + (rule.error ? ' · ' + labels[rule.error] : '') + '</p>'
        + (rule.retainSince === undefined ? '' : '<p class="small">长期保存授权自 ' + formatted(rule.retainSince) + ' 起生效。</p>')
        + policyFlags(rule)
        + '<button name="action" value="save">保存</button>'
        + (ruleSendMode(rule) === 'direct' ? '<button name="action" value="revoke_direct">撤销长期发送</button>' : '')
        + '<button name="action" value="remove">撤销全部</button></form>').join('') + '</details>';
    const drafts = account.vault.pendingDrafts(now());
    const confirmation = '<details' + (drafts.length ? ' open' : '') + '><summary>发送草稿 · ' + drafts.length + '</summary>'
      + (drafts.length ? drafts.map((draft) => {
        const content = draft.payload!;
        return '<section><p>发送给 <code>' + escape(content.chatId) + '</code></p>'
          + (content.text ? '<pre>' + escape(content.text) + '</pre>' : '')
          + (content.quoteId ? '<p class="small">引用消息 <code>' + escape(content.quoteId) + '</code></p>' : '')
          + (content.attachment ? '<p>附件 ' + escape(content.attachment.name) + ' · ' + escape(content.attachment.mime)
            + ' · <a href="' + path + '/send?attachment=' + escape(draft.id) + '">下载核对</a></p>' : '')
          + (draft.state === 'upload' ? '<p><a href="' + uploadPath(draft.id) + '">选择附件</a></p>' : '')
          + '<form method="post" action="' + path + '/send">' + hidden + input('draftId', draft.id)
          + (draft.chatReview?.sendId === null ? '<p>请在原 ChatGPT 对话中确认本条消息。</p>'
            : draft.state === 'pending' ? '<button class="primary" name="action" value="approve">确认发送</button>' : '')
          + '<button name="action" value="deny">拒绝</button></form></section>';
      }).join('') : '<p>当前没有待确认的消息。</p>') + '</details>';
    const receipts = account.vault.recentSendReceipts(now());
    const openReceipts = [feedback.send_processed, feedback.send_check_required, feedback.denied].includes(notice ?? '');
    const receiptList = receipts.length ? '<details id="receipts"' + (openReceipts ? ' open' : '') + '><summary>最近发送回执</summary><ul>'
      + receipts.map(item => '<li><a href="' + receiptPath(escape(item.id)) + '">查看 ' + formatted(item.created)
        + ' 的回执</a>' + (item.state === 'denied' ? ' · 已拒绝发送' : '') + '</li>').join('') + '</ul></details>' : '';
    const autoDownload = autoDownloadLimit === null ? '暂时无法核对'
      : autoDownloadLimit === 0 ? '仅缩略图和语音' : autoDownloadLimit.toLocaleString('zh-CN') + ' 字节';
    const data = '<details><summary>数据保留与事件</summary><dl><dt>网关短期留存</dt><dd>最多 7 天</dd><dt>最近清理</dt><dd>'
      + formatted(retention.lastCleanupAt) + '</dd><dt>网关消息副本</dt><dd>' + retention.messages
      + '</dd><dt>长期归档</dt><dd>' + retention.retainedMessages
      + '</dd><dt>网关事件</dt><dd>' + retention.events
      + '</dd><dt>附件暂存待清理</dt><dd>' + retention.stagingUploads.pending
      + '</dd><dt>暂存超过 7 天</dt><dd>' + retention.stagingUploads.overdue
      + '</dd><dt>暂存回执未确认</dt><dd>' + retention.stagingUploads.unconfirmed
      + '</dd><dt>原生附件自动下载</dt><dd>' + autoDownload + '</dd></dl>'
      + (retention.stagingUploads.lastUnconfirmedAt ? '<p class="muted">最近一次暂存回执未确认 · '
        + formatted(retention.stagingUploads.lastUnconfirmedAt) + '</p>' : '')
      + '<p class="muted">原生历史和已有媒体缓存沿用微信自己的保存机制。缩略图和语音会由原生微信自动下载。</p>'
      + '<a href="#recent-events">查看状态与异常</a> · <a href="'
      + escape(path + '?' + new URLSearchParams({ recalls: '1', view: session.eventView })) + '">查看撤回消息</a></details>';
    const liveUrl = path + '/events?' + new URLSearchParams({ view: session.eventView, after: String(account.vault.latestEventCursor()) });
    const recent = account.vault.recentEvents(12, now()).map(eventSummary);
    const events = '<section id="recent-events" data-stream="' + escape(liveUrl) + '"><h2>最近状态与异常</h2>'
      + '<p class="muted" role="status"></p><div role="log" aria-label="微信事件"><ul>'
      + recent.map(event => '<li>' + escape([event.time, event.description, event.chatId].filter(Boolean).join(' · ')) + '</li>').join('')
      + '</ul></div><p data-empty' + (recent.length ? ' hidden' : '') + '>暂无事件记录。</p></section>'
      + '<script nonce="' + nonce + '">' + liveEvents + '</script>';
    const switchForm = handoff && handoff !== account ? '<section><p>收到 ' + escape(handoff.label) + ' 的登录请求。</p>'
      + '<form action="' + path + '" method="post">' + hidden + input('selectAccount', handoff.id)
      + '<button>查看这个账号的登录状态</button></form></section>' : '';
    const body = '<header><div><h1>StickOS 微信</h1><p class="muted">账号和消息权限管理</p></div>'
      + '<form method="post" action="' + path + '/close">' + hidden + '<button>退出管理页</button></form></header>'
      + (notice ? '<p class="notice" role="status">' + escape(notice) + '</p>' : '')
      + switchForm + '<div class="grid">' + status + scan + '</div>' + confirmation + receiptList + rules + events + data;
    return doc('StickOS 微信', body);
  }

  const clean = setInterval(housekeeping, 60_000);
  clean.unref();
  const loginUpdates = login.config ? setInterval(() => {
    void Promise.allSettled([...accounts.entries.values()].map(account => login.status(account)));
  }, 10_000) : undefined;
  loginUpdates?.unref();
  let preparing = false;
  const auto = login.config?.autoPrepare ? setInterval(() => {
    if (preparing) return;
    preparing = true;
    void Promise.allSettled([...accounts.entries.values()].map((account) => login.prepareAutomatically(account)))
      .finally(() => { preparing = false; });
  }, 60_000) : undefined;
  auto?.unref();
  return { router, close: () => {
    clearInterval(clean);
    clearInterval(auto);
    clearInterval(loginUpdates);
    for (const session of sessions.values()) for (const end of session.streamEnds) end();
    sessions.clear();
    pages.clear();
  } };
}
