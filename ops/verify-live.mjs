import assert from 'node:assert/strict';
import { randomBytes, randomInt, createHash } from 'node:crypto';
import { once } from 'node:events';
import { mkdtemp, rm, writeFile } from 'node:fs/promises';
import { createServer } from 'node:http';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { setTimeout as delay } from 'node:timers/promises';
import { pathToFileURL } from 'node:url';
import { Client } from '@modelcontextprotocol/sdk/client/index.js';
import { StreamableHTTPClientTransport } from '@modelcontextprotocol/sdk/client/streamableHttp.js';

const gateway = 'https://mcp.example.test';
const sentinelIssuer = 'https://auth.example.test';
const workbenchOrigin = 'https://example.test';
const workbenchIssuerPath = '/yorozuya/api';
const workbenchPath = workbenchIssuerPath + '/mcp/';
const homework = 'https://zuoyebang.example.test';
const questionScope = 'question:search';
const serviceLabels = { wechat: 'StickOS 微信', yorozuya: '万事屋 V2', zuoyebang: '作业帮',
  souti: '搜题聚合', sentinel: '服务器管理 MCP' };
const expectedTools = {
  wechat: [
    'wechat_list_chats', 'wechat_get_messages', 'wechat_search_messages', 'wechat_list_unread',
    'wechat_search_contacts', 'wechat_get_contact', 'wechat_list_groups', 'wechat_get_group_details',
    'wechat_list_group_members', 'wechat_get_media', 'wechat_list_send_whitelist', 'wechat_send_message', 'wechat_prepare_text_batch',
    'wechat_get_media_batch', 'wechat_request_media_download',
    'wechat_reply_message', 'wechat_send_attachment', 'wechat_request_attachment_upload', 'wechat_get_send_status',
    'wechat_get_connection_status', 'wechat_get_retention_status', 'wechat_list_events', 'wechat_get_listening_rules',
    'wechat_request_login',
  ],
  yorozuya: [
    'workbench_orient_and_start', 'workbench_record_turn', 'workbench_finish_session',
    'workbench_memory_and_tasks', 'workbench_upload_attachment', 'workbench_vault', 'workbench_recall_and_devices',
  ],
  zuoyebang: ['zuoyebang_status', 'zuoyebang_search_text', 'zuoyebang_search_image', 'zuoyebang_get_question', 'zuoyebang_refresh_session'],
  souti: ['status', 'search_text', 'search_image', 'get_question'],
};
const nativeAccepted = new Set(['accepted', 'succeeded']);
const fixtureSize = 28 * 1024 * 1024;

const newToken = () => randomBytes(32).toString('base64url');
const codePattern = /^[A-Za-z0-9_-]{24}$/;
const oauthForm = (fields) => ({ method: 'POST', body: new URLSearchParams(fields) });

function checkedUrl(value, allowedOrigin, failMessage) {
  assert.ok(typeof value === 'string' && value.length <= 2048, failMessage);
  const url = new URL(value);
  assert.ok(url.origin === allowedOrigin && !url.username && !url.password && !url.hash, failMessage);
  return url;
}

const request = (target, options, signal) => fetch(target, {
  ...options, redirect: 'error', signal: AbortSignal.any([AbortSignal.timeout(10_000), ...(signal ? [signal] : [])]),
});

async function discover(target, signal) {
  const sentinel = target.pathname === '/mcp' && target.origin === gateway;
  const nativeWorkbench = target.pathname === workbenchPath && target.origin === workbenchOrigin;
  const service = sentinel ? 'sentinel' : nativeWorkbench ? 'yorozuya' : target.pathname === '/mcp' && target.origin === homework ? 'zuoyebang'
    : /^\/(wechat|yorozuya|zuoyebang|souti)\/mcp$/.exec(target.pathname)?.[1];
  assert.ok(service, '请选择微信、万事屋 V2 或作业帮的 MCP 入口');
  assert.ok(!target.search && !target.hash && !target.username && !target.password
    && (target.protocol === 'https:' || (target.protocol === 'http:' && target.hostname === '127.0.0.1')), 'MCP 必须使用 HTTPS 或隔离回环 HTTP');
  const response = await request(target, { method: 'POST' }, signal);
  assert.equal(response.status, 401, '匿名 MCP 请求未返回 401');
  const header = response.headers.get('www-authenticate') ?? '';
  const advertised = /^Bearer\b/i.test(header) && /\bresource_metadata="([^"]+)"/i.exec(header)?.[1];
  const metaUrl = checkedUrl(advertised, target.origin, 'MCP 未提供同源的 OAuth 资源发现地址');
  const base = '/.well-known/oauth-protected-resource';
  assert.ok(metaUrl.pathname === base + target.pathname || target.pathname === '/mcp' && metaUrl.pathname === base,
    'OAuth 资源发现路径与 MCP 入口不符');
  const resourceResponse = await request(metaUrl, {}, signal);
  assert.equal(resourceResponse.status, 200, 'OAuth 资源元数据无法读取');
  const document = await resourceResponse.json();
  const resource = target.pathname === '/mcp' && document.resource === target.origin ? target.origin : target.href;
  assert.equal(document.resource, resource, 'OAuth 资源标识与 MCP 入口不符');
  const scopes = document.scopes_supported;
  assert.ok(Array.isArray(scopes) && scopes.length && scopes.every(scope => /^[\w.:-]+$/.test(scope)), 'OAuth 缺少有效的权限元数据');
  if (service === 'wechat') assert.ok(scopes.includes('wechat:read') && scopes.includes('offline_access'), '微信 OAuth 缺少读取或离线权限');
  if (service === 'souti') assert.ok(scopes.includes(questionScope), '搜题聚合 OAuth 缺少搜题权限');
  if (service === 'yorozuya') assert.ok(scopes.includes(nativeWorkbench ? 'workbench' : 'yorozuya:workbench'), '万事屋 V2 OAuth 缺少工作台权限');
  const expectedIssuer = sentinel ? sentinelIssuer : nativeWorkbench ? target.origin + workbenchIssuerPath : target.origin;
  const issuer = Array.isArray(document.authorization_servers) && document.authorization_servers.find(url =>
    url === expectedIssuer || service === 'zuoyebang' && url === expectedIssuer + '/'
    || service === 'wechat' && url === expectedIssuer + '/oauth/wechat');
  assert.ok(issuer, 'OAuth 签发方与此入口的配置不符');
  const issuerUrl = new URL(issuer);
  const issuerMetadata = issuerUrl.origin + '/.well-known/oauth-authorization-server' + issuerUrl.pathname.replace(/\/$/, '');
  const metadataResponse = await request(issuerMetadata, {}, signal);
  assert.equal(metadataResponse.status, 200, 'OAuth 签发方元数据无法读取');
  const metadata = await metadataResponse.json();
  assert.equal(metadata.issuer, issuer, 'OAuth 签发方不符');
  assert.ok(metadata.code_challenge_methods_supported?.includes('S256'), 'OAuth 未提供 S256 PKCE');
  if (service === 'wechat' && issuerUrl.pathname === '/oauth/wechat') {
    assert.deepEqual(metadata.scopes_supported, scopes, '微信签发方应只发布微信资源的权限');
  }
  if (service === 'wechat' || service === 'yorozuya') {
    assert.equal(metadata.authorization_response_iss_parameter_supported, true, 'OAuth 回调缺少签发方校验声明');
  }
  return { service, resource, metadata, scopes };
}

const showAuthorization = (url) => {
  console.log('在当前电脑的浏览器打开授权地址，并在页面输入验证器动态码。');
  console.log(url.href);
};

async function listenForBrowserCallback(receiver) {
  // The OS dynamic range can include ports blocked by browsers and Fetch.
  for (let attempt = 0; attempt < 12; attempt++) {
    const port = randomInt(49_152, 65_536);
    const listening = once(receiver, 'listening');
    receiver.listen(port, '127.0.0.1');
    try {
      await listening;
      return port;
    } catch (error) {
      if (error.code !== 'EADDRINUSE' && error.code !== 'EACCES') throw error;
    }
  }
  throw new Error('暂时找不到可用的本机授权回调端口。');
}

async function browserAuthorization(resource, metadata, scope, authorize, signal) {
  const issuerOrigin = new URL(metadata.issuer).origin;
  const registration = checkedUrl(metadata.registration_endpoint, issuerOrigin, '此入口需要已经注册的 OAuth 客户端');
  const tokenUrl = checkedUrl(metadata.token_endpoint, issuerOrigin, 'OAuth 换取令牌的地址与签发方不符');
  const consent = checkedUrl(metadata.authorization_endpoint, issuerOrigin, 'OAuth 授权地址与签发方不符');
  const verifier = newToken();
  const state = newToken();
  let acceptCode;
  const code = new Promise((resolve) => { acceptCode = resolve; });
  const receiver = createServer((req, res) => {
    if (req.method !== 'GET' || !req.url?.startsWith('/callback?')) return res.writeHead(400).end('授权回调不匹配');
    const callback = new URL(req.url, 'http://127.0.0.1');
    const issuer = callback.searchParams.get('iss');
    const states = callback.searchParams.getAll('state');
    const issued = callback.searchParams.getAll('code');
    if (states.length !== 1 || states[0] !== state
      || ((issuer !== null || metadata.authorization_response_iss_parameter_supported) && issuer !== metadata.issuer)
      || issued.length !== 1 || !issued[0]) {
      res.writeHead(400).end('授权回调不匹配');
      return;
    }
    res.writeHead(200, { 'Content-Type': 'text/plain; charset=utf-8', 'Cache-Control': 'no-store' });
    res.end('授权已接收，可以回到终端查看验收结果。');
    acceptCode(issued[0]);
  });
  const port = await listenForBrowserCallback(receiver);
  const redirectUri = 'http://127.0.0.1:' + port + '/callback';
  const timer = new AbortController();
  const waiting = AbortSignal.any([timer.signal, ...(signal ? [signal] : [])]);
  try {
    const result = await request(registration, {
      method: 'POST', headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ client_name: 'StickOS MCP 验收', redirect_uris: [redirectUri],
        token_endpoint_auth_method: 'none', grant_types: ['authorization_code', 'refresh_token'] }),
    }, signal);
    assert.equal(result.status, 201, 'OAuth 动态客户端注册未通过');
    const { client_id } = await result.json();
    assert.ok(typeof client_id === 'string' && client_id, 'OAuth 注册未返回客户端标识');
    consent.search = new URLSearchParams({ client_id, redirect_uri: redirectUri, response_type: 'code',
      code_challenge_method: 'S256', code_challenge: createHash('sha256').update(verifier).digest('base64url'), resource, scope, state });
    const [authCode] = await Promise.race([
      Promise.all([code, authorize(consent)]),
      delay(5 * 60_000, undefined, { signal: waiting }).then(() => { throw new Error('等待浏览器授权超时'); }),
    ]);
    const response = await request(tokenUrl, oauthForm({ grant_type: 'authorization_code', client_id, code: authCode,
      code_verifier: verifier, redirect_uri: redirectUri, resource }), signal);
    assert.equal(response.status, 200, 'PKCE 换取令牌未通过');
    return { clientId: client_id, tokens: await response.json() };
  } finally {
    timer.abort();
    receiver.closeAllConnections();
    receiver.close();
  }
}

function showApproval({ management, upload, fixture, text }) {
  if (fixture) {
    console.log('请在附件入口选择以下 28 MiB 的合成文件，然后在管理页核对并批准发给 filehelper。');
    console.log(fixture);
    console.log(upload.href);
  } else {
    console.log('请在管理页的发送草稿中核对以下文本，并仅批准发给 filehelper 的这条草稿。');
    console.log(text);
    console.log(management.href);
  }
}

function details(status) {
  if (status.result?.structuredContent) return status.result.structuredContent;
  const text = status.result?.content?.find(item => item.type === 'text')?.text;
  return text ? JSON.parse(text) : status.result ?? {};
}

async function waitForReceipt(call, draft, signal) {
  const deadline = Date.now() + 12 * 60_000;
  const approvalExpiry = Date.parse(draft.expiresAt);
  assert.ok(Number.isFinite(approvalExpiry), '草稿缺少有效期');
  while (Date.now() < deadline) {
    const status = await call('wechat_get_send_status', { approvalId: draft.approvalId });
    const receipt = details(status);
    if (status.state === 'done' && nativeAccepted.has(receipt.state) && !receipt.error
      && typeof receipt.sendId === 'string' && receipt.sendId) return receipt;
    if (status.state === 'denied') throw new Error('本次草稿已被拒绝');
    if (receipt.error && receipt.error !== 'send_outcome_unknown') {
      const reason = /^[a-z_]{1,80}$/.test(receipt.nativeReason ?? '') ? `（${receipt.nativeReason}）` : '';
      throw new Error('微信未受理本次发送' + reason);
    }
    if (status.state.startsWith('awaiting_') && Date.now() >= approvalExpiry) throw new Error('草稿已到期');
    await delay(1250, undefined, { signal });
  }
  throw new Error('微信回执尚未确认，请先在文件传输助手核对这次发送');
}

async function verifySentAttachment(call, filename, signal) {
  const deadline = Date.now() + 45_000;
  do {
    const history = await call('wechat_get_messages', { chatId: 'filehelper', limit: 20 });
    for (const message of history.items) {
      if (message.direction !== 'outgoing' || message.type !== 49) continue;
      const { assets } = await call('wechat_get_media', { chatId: 'filehelper', messageId: message.id });
      if (assets.some(item => item.filename === filename && item.byteLength === fixtureSize)) return;
    }
    await delay(1000, undefined, { signal });
  } while (Date.now() < deadline);
  throw new Error('微信返回了受理回执，但在文件传输助手找不到同名同大小的测试附件');
}

async function verifySend(call, mode, target, approve, report, signal) {
  const whitelist = await call('wechat_list_send_whitelist', { chatId: 'filehelper' });
  assert.ok(whitelist.chatIds.includes('filehelper'), '发送验收需要文件传输助手已经在白名单内');
  assert.notEqual(whitelist.mode, 'direct', '逐条审批验收需要使用逐条审批模式');
  const denied = await call('wechat_send_message', {
    chatId: 'mcp-denied-' + newToken().slice(0, 16), text: 'StickOS MCP 白名单验收', idempotencyKey: newToken(),
  }, 'recipient_not_allowed');
  assert.equal(denied.error, 'recipient_not_allowed');
  report('通过非白名单拦截');
  const key = newToken();
  const suffix = key.slice(0, 12);
  const text = 'StickOS MCP 文本验收 ' + suffix;
  const segmented = mode === 'segmented';
  const create = () => segmented ? call('wechat_request_attachment_upload', { chatId: 'filehelper', idempotencyKey: key })
    : call('wechat_send_message', { chatId: 'filehelper', text, idempotencyKey: key });
  const draft = await create();
  const pending = segmented ? 'awaiting_attachment_upload' : 'awaiting_owner_approval';
  assert.ok(draft.state === pending && codePattern.test(draft.approvalId) && draft.idempotencyKey === key, '服务未返回受保护的待审批草稿');
  const duplicate = await create();
  assert.ok(duplicate.approvalId === draft.approvalId && duplicate.state === pending, '重复申请生成了不同草稿或绕过审批');
  const management = checkedUrl(draft.managementUrl, target.origin, '管理页地址与 MCP 不同源');
  assert.equal(management.pathname, '/wechat/manage');
  let directory;
  try {
    let file, upload, filename;
    if (segmented) {
      assert.ok(draft.maxUploadBytes?.file >= fixtureSize, '管理页附件上限不足 28 MiB');
      upload = checkedUrl(draft.uploadUrl, target.origin, '附件入口与 MCP 不同源');
      assert.ok(upload.pathname === '/wechat/manage/send' && upload.search === '?upload=' + draft.approvalId, '附件入口与草稿不符');
      directory = await mkdtemp(join(tmpdir(), 'stickos-mcp-acceptance-'));
      filename = 'stickos-mcp-28MiB-' + suffix + '.txt';
      file = join(directory, filename);
      const bytes = Buffer.alloc(fixtureSize, 'Synthetic StickOS MCP attachment for File Helper acceptance only.\n');
      await writeFile(file, bytes, { mode: 0o600, flag: 'wx' });
    }
    await approve({ management, upload, fixture: file, text, approvalId: draft.approvalId });
    const receipt = await waitForReceipt(call, draft, signal);
    const repeat = await create();
    assert.ok(repeat.approvalId === draft.approvalId && details(repeat).sendId === receipt.sendId, '重复请求未返回同一份微信回执');
    if (filename) await verifySentAttachment(call, filename, signal);
    report(segmented ? '通过 28 MiB 附件审批、原生回执、文件传输助手核对和幂等重试'
      : '通过文本审批、原生回执和幂等重试');
  } finally {
    if (directory) await rm(directory, { recursive: true, force: true });
  }
}

export async function verifyLive(address, { mode, preflight = false, signal, report = console.log,
  authorize = showAuthorization, approve = showApproval } = {}) {
  const target = new URL(address);
  if (target.origin === workbenchOrigin && target.pathname === workbenchPath.slice(0, -1)) target.pathname = workbenchPath;
  const { service, resource, metadata, scopes } = await discover(target, signal);
  assert.ok(!mode || service === 'wechat' && ['text', 'segmented'].includes(mode), '发送验收仅适用于微信');
  assert.ok(!preflight || !mode, '公网探活与发送验收不能一起运行');
  report(serviceLabels[service] + ' 通过匿名 401、资源发现和 S256 PKCE 检查');
  if (preflight) {
    if (!metadata.registration_endpoint) report('此签发方未公布动态注册接口，已有客户端可使用各自的注册信息。');
    return;
  }
  assert.ok(service !== 'sentinel', '服务器管理 MCP 仅支持 --preflight。万事屋 V2 请使用其独立入口。');
  const requested = service === 'souti' ? scopes.filter(scope => scope === questionScope || scope === 'offline_access')
    : scopes.filter(scope => scope !== 'wechat:send' || mode);
  const { tokens, clientId } = await browserAuthorization(resource, metadata, requested.join(' '), authorize, signal);
  const client = new Client({ name: 'stickos-mcp-live-verifier', version: '0.2.0' });
  try {
    assert.ok(tokens.access_token && Number.isFinite(tokens.expires_in) && tokens.expires_in > 0, 'OAuth 未返回有效令牌');
    if (service === 'wechat') assert.ok(tokens.expires_in === 3600 && tokens.refresh_token, '微信 OAuth 未返回一小时令牌及刷新令牌');
    if (mode) assert.ok(tokens.scope?.split(/\s+/).includes('wechat:send'), '本次 OAuth 未授权发送');
    const options = { timeout: 15_000, signal };
    await client.connect(new StreamableHTTPClientTransport(target, {
      requestInit: { redirect: 'error', headers: { Authorization: 'Bearer ' + tokens.access_token } },
    }), options);
    const { tools } = await client.listTools(undefined, options);
    const names = new Set(tools.map(({ name }) => name));
    for (const name of expectedTools[service]) assert.ok(names.has(name), '缺少工具 ' + name);
    report('通过 OAuth 授权和 tools/list，已发现', tools.length, '个工具');
    const call = async (name, args = {}, expectedError) => {
      const result = await client.callTool({ name, arguments: args }, undefined, options);
      assert.equal(result.isError ?? false, Boolean(expectedError), name + ' 调用状态与预期不符');
      const text = result.content?.find(item => item.type === 'text')?.text;
      const data = result.structuredContent ?? (text ? JSON.parse(text) : {});
      if (expectedError) assert.equal(data.error, expectedError);
      return data;
    };
    if (service === 'zuoyebang') {
      await call('zuoyebang_status');
      report('通过作业帮后端状态工具');
    } else if (service === 'souti') {
      const info = await call('status', { probe: false });
      assert.ok(Array.isArray(info?.sources) && info.sources.some(source => source?.id === 'zuoyebang' && source.state === 'available'),
        '搜题聚合未报告作业帮可用');
      report('通过搜题聚合的作业帮状态工具');
    } else if (service === 'wechat') {
      const connection = await call('wechat_get_connection_status');
      assert.ok(connection.state === 'online' && connection.identityVerified, '微信当前未在线或未通过身份核对');
      const retention = await call('wechat_get_retention_status');
      assert.equal(retention.shortTermDays, 7);
      report('通过微信连接身份及七天保留状态检查');
      if (mode) await verifySend(call, mode, target, approve, report, signal);
    }
  } finally {
    await client.close().catch(() => undefined);
    if (metadata.revocation_endpoint && tokens.refresh_token) {
      try {
        const revoke = checkedUrl(metadata.revocation_endpoint, new URL(metadata.issuer).origin, 'OAuth 撤销端点与签发方不符');
        const response = await request(revoke, oauthForm({ client_id: clientId, token: tokens.refresh_token }));
        assert.equal(response.status, 200);
      } catch { report('本次临时验收授权的撤销未确认'); }
    }
  }
}

async function main(args) {
  const flags = args.filter(arg => arg.startsWith('--'));
  assert.ok(flags.every(arg => ['--preflight', '--send-test', '--segmented-send-test'].includes(arg)) && flags.length <= 1,
    '用法：npm run verify:live -- <MCP 地址> [--preflight | --send-test | --segmented-send-test]');
  const urls = args.filter(arg => !arg.startsWith('--'));
  assert.equal(urls.length, 1, '每次验收填写一个 MCP 地址');
  const mode = flags.includes('--send-test') ? 'text' : flags.includes('--segmented-send-test') ? 'segmented' : undefined;
  const stop = new AbortController();
  const cancel = () => stop.abort(new Error('验收已取消'));
  process.once('SIGINT', cancel);
  process.once('SIGTERM', cancel);
  try {
    await verifyLive(urls[0], { mode, preflight: flags.includes('--preflight'), signal: stop.signal });
  } finally {
    process.off('SIGINT', cancel);
    process.off('SIGTERM', cancel);
  }
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  main(process.argv.slice(2)).catch((error) => {
    console.error('验收失败', error.message);
    process.exitCode = 1;
  });
}
