import assert from 'node:assert/strict';
import { randomBytes } from 'node:crypto';
import { once } from 'node:events';
import { existsSync } from 'node:fs';
import { mkdtemp, rm } from 'node:fs/promises';
import { createServer } from 'node:http';
import { dirname, join, resolve } from 'node:path';
import { Client as ModernClient, StreamableHTTPClientTransport as ModernTransport } from '@modelcontextprotocol/client';
import { Client } from '@modelcontextprotocol/sdk/client/index.js';
import { StreamableHTTPClientTransport } from '@modelcontextprotocol/sdk/client/streamableHttp.js';
import { hubSchema, readConfig, writeNewPrivateFile } from '../dist/config.js';
import { base32Encode, hashMasterPassword, newRecoveryCode, newToken, pkceChallenge, recoveryHash, totpAtStep } from '../dist/credentials.js';
import { createHub } from '../dist/main.js';
import { record, WxApi, WxApiError } from '../dist/wechat-api.js';
import { inspectPdf } from '../dist/wechat-pdf.js';
import { matchesVaultIdentity } from '../dist/wechat-vault.js';
import { syntheticPdf } from './wechat-pdf-fixture.mjs';

async function nativeReleaseAccount({ accountId, endpoint, tokenFile, management }, requireBoundAccount) {
  let username;
  try {
    const api = new WxApi(endpoint, accountId, tokenFile);
    const account = record(await api.json(''));
    if (account.id !== accountId || typeof account.authenticated !== 'boolean') return { block: 'native_account_unverified' };
    if (account.connection === 'reconnecting') return { block: 'reconnecting' };
    if (!account.authenticated) return { block: 'login_required' };
    if (account.connection !== 'online') return { block: 'native_not_online' };
    if (typeof account.ownUsername !== 'string' || !account.ownUsername.length || account.ownUsername.length > 256) {
      return { block: 'native_account_unverified' };
    }
    username = account.ownUsername;
  } catch (error) {
    return { block: error instanceof WxApiError && [401, 403, 404].includes(error.status) ? 'native_access_denied' : 'native_api_unavailable' };
  }
  try {
    const matches = management && matchesVaultIdentity(management.dataDir, management.keyFile, accountId, username);
    if (matches === false) return { block: 'account_changed' };
    if (requireBoundAccount && matches !== true) return { block: 'native_account_unverified' };
  } catch {
    return { block: 'native_account_unverified' };
  }
  return { username };
}

process.umask(0o077);
const { hub: live } = readConfig();
assert.ok(live.wechat);
const requireBoundAccount = process.argv[2] === '--require-bound-account';
assert.ok(process.argv.length === (requireBoundAccount ? 3 : 2));
const releaseAccount = await nativeReleaseAccount(live.wechat, requireBoundAccount);
if (releaseAccount.block) {
  console.error('WeChat release preflight blocked (' + releaseAccount.block + ').');
  process.exit(1);
}
assert.equal(await inspectPdf(syntheticPdf()), 'accepted');
const parent = resolve(dirname(live.statePath));
const temporary = await mkdtemp(join(parent, 'wechat-release-check-'));
assert.equal(dirname(temporary), parent);
const server = createServer();
let gateway;
let client;
let modern;
try {
  server.listen(0, '127.0.0.1');
  await once(server, 'listening');
  const port = server.address().port;
  const origin = 'http://127.0.0.1:' + port;
  const resource = origin + '/wechat/mcp';
  const dataKey = join(temporary, 'vault.key');
  writeNewPrivateFile(dataKey, newToken());
  const config = hubSchema.parse({ publicOrigin: origin, port, statePath: join(temporary, 'state.db'),
    wechat: { accountId: live.wechat.accountId, endpoint: live.wechat.endpoint, tokenFile: live.wechat.tokenFile,
      sendWhitelist: live.wechat.sendWhitelist, sendsPerMinute: live.wechat.sendsPerMinute,
      management: { dataDir: join(temporary, 'vault'), keyFile: dataKey, additionalAccounts: [] } } });
  const secret = base32Encode(randomBytes(20));
  const auth = { version: 1, totpSecret: secret, tokenSecret: newToken(), masterPasswordHash: hashMasterPassword(newToken()),
    requireMasterPassword: false, recoveryCodeHashes: Array.from({ length: 8 }, () => recoveryHash(newRecoveryCode())) };
  gateway = createHub(config, auth);
  assert.ok(gateway.wechatAccounts.primary.vault.pinIdentity(releaseAccount.username, config.wechat.sendWhitelist, Date.now()));
  server.on('request', gateway.app);
  assert.equal((await fetch(resource, { method: 'POST' })).status, 401);
  assert.equal((await fetch(origin + '/wechat/manage')).status, 200);
  const loginPage = await fetch(origin + '/wechat/manage/login');
  assert.equal(loginPage.status, 200);
  assert.match(loginPage.headers.get('cache-control'), /no-store/);
  assert.match(await loginPage.text(), /验证器 6 位动态码/);
  assert.equal((await fetch(origin + '/wechat/manage/qr')).status, 401);
  assert.equal((await fetch(origin + '/wechat/manage/events')).status, 401);
  assert.equal((await fetch(origin + '/wechat/manage/policy', { method: 'POST' })).status, 401);
  const uploadGate = await fetch(origin + '/wechat/manage/send?upload=' + newToken(18));
  assert.equal(uploadGate.status, 200);
  const uploadGateHtml = await uploadGate.text();
  assert.match(uploadGateHtml, /验证器 6 位动态码/);
  assert.doesNotMatch(uploadGateHtml, /type="file"/);
  const downloadUrl = origin + '/wechat/manage?download=' + newToken(18);
  const downloadGate = await fetch(downloadUrl);
  assert.equal(downloadGate.status, 200);
  assert.match(downloadGate.headers.get('cache-control'), /no-store/);
  const downloadGateHtml = await downloadGate.text();
  assert.match(downloadGateHtml, /验证器 6 位动态码/);
  assert.doesNotMatch(downloadGateHtml, /确认下载<\/button>/);
  assert.equal((await fetch(downloadUrl, { method: 'POST', headers: { Origin: origin }, body: new URLSearchParams() })).status, 401);

  const issuer = origin + '/oauth/wechat';
  const discovery = await fetch(origin + '/.well-known/oauth-authorization-server/oauth/wechat');
  assert.equal(discovery.status, 200);
  const metadata = await discovery.json();
  assert.equal(metadata.issuer, issuer);
  assert.deepEqual(metadata.scopes_supported, ['wechat:read', 'wechat:send', 'offline_access']);
  assert.equal(metadata.registration_endpoint, issuer + '/register');
  assert.equal(metadata.authorization_endpoint, issuer + '/authorize');
  assert.equal(metadata.token_endpoint, issuer + '/token');
  const redirectUri = origin + '/verify-return';
  const registered = await fetch(metadata.registration_endpoint, { method: 'POST', headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ client_name: 'Isolated read-only release verification', redirect_uris: [redirectUri] }) });
  assert.equal(registered.status, 201);
  const { client_id } = await registered.json();
  const verifier = newToken();
  const state = newToken();
  const query = new URLSearchParams({ client_id, redirect_uri: redirectUri, response_type: 'code', code_challenge_method: 'S256',
    code_challenge: pkceChallenge(verifier), resource, scope: 'wechat:read', state });
  const form = await fetch(metadata.authorization_endpoint + '?' + query);
  assert.equal(form.status, 200);
  const cookie = form.headers.get('set-cookie')?.split(';')[0];
  const id = /name="interaction" value="([^"]+)"/.exec(await form.text())?.[1];
  assert.ok(id && cookie);
  const approval = await fetch(metadata.authorization_endpoint, { method: 'POST', redirect: 'manual',
    headers: { Origin: origin, Cookie: cookie }, body: new URLSearchParams({ interaction: id,
      credential: totpAtStep(secret, Math.floor(Date.now() / 30000)), factor: 'totp', action: 'approve' }) });
  assert.equal(approval.status, 303);
  const redirect = new URL(approval.headers.get('location'));
  assert.equal(redirect.searchParams.get('state'), state);
  assert.equal(redirect.searchParams.get('iss'), issuer);
  const obtained = await fetch(metadata.token_endpoint, { method: 'POST', body: new URLSearchParams({
    grant_type: 'authorization_code', code: redirect.searchParams.get('code'), code_verifier: verifier,
    resource, redirect_uri: redirectUri, client_id }) });
  assert.equal(obtained.status, 200);
  const { access_token } = await obtained.json();

  client = new Client({ name: 'stickos-read-only-release', version: '0.2.22' });
  await client.connect(new StreamableHTTPClientTransport(new URL(resource), { requestInit: {
    headers: { Authorization: 'Bearer ' + access_token },
  } }));
  const { tools } = await client.listTools();
  assert.ok(tools.every(tool => tool.outputSchema?.type === 'object'));
  assert.equal(tools.length, 31);
  const textSender = tools.find(tool => tool.name === 'wechat_send_message');
  const sendTemplate = textSender?._meta?.ui?.resourceUri;
  assert.equal(sendTemplate, 'ui://stickos/wechat-send-confirmation-v2.html');
  assert.equal(textSender.inputSchema.properties.requireConfirmation.type, 'boolean');
  assert.deepEqual(tools.find(tool => tool.name === 'wechat_decide_chat_send')?._meta?.ui?.visibility, ['app']);
  const cardResource = await client.readResource({ uri: sendTemplate });
  assert.match(cardResource.contents[0].text, /输入「确认发送」后按回车/);
  assert.equal((await client.readResource({ uri: 'ui://stickos/wechat-send-confirmation-v1.html' })).contents[0].text, cardResource.contents[0].text);
  assert.equal(tools.find(tool => tool.name === 'wechat_prepare_text_batch')?.annotations?.readOnlyHint, false);
  const login = tools.find(tool => tool.name === 'wechat_request_login');
  assert.deepEqual(login?.inputSchema.properties?.method?.enum, ['management', 'saved-device']);
  assert.equal(login?.annotations?.readOnlyHint, false);
  assert.ok(tools.find(tool => tool.name === 'wechat_get_messages')?.inputSchema.properties?.source?.enum?.includes('recalled'));
  const history = tools.find(tool => tool.name === 'wechat_get_messages');
  assert.equal(history?.inputSchema.properties?.mediaContext?.properties?.maxMedia?.maximum, 8);
  assert.equal(history?.inputSchema.properties?.mediaContext?.properties?.maxTranscripts?.maximum, 6);
  const coverageSchema = history?.outputSchema.properties?.mediaContext?.properties;
  assert.equal(coverageSchema?.pendingMessageIds?.type, 'array');
  assert.equal(coverageSchema?.unreadMessageIds?.type, 'array');
  assert.equal(coverageSchema?.withMediaBlocks?.type, 'integer');
  assert.equal(coverageSchema?.withText?.type, 'integer');
  for (const name of ['wechat_list_chats', 'wechat_search_messages', 'wechat_get_connection_status', 'wechat_send_message', 'wechat_get_forwarded_messages']) {
    assert.ok(tools.some(tool => tool.name === name));
  }
  const search = tools.find(tool => tool.name === 'wechat_search_messages');
  assert.equal(search?.inputSchema.properties?.attachmentName?.type, 'string');
  assert.equal(search?.inputSchema.properties?.compact?.type, 'boolean');
  assert.equal(search?.outputSchema.properties?.items?.items?.properties?.snippet?.type, 'string');
  assert.equal(search?.outputSchema.properties?.items?.items?.properties?.content?.properties?.matchedAttachments?.type, 'array');
  const attachmentFormats = tools.find(tool => tool.name === 'wechat_send_attachment')?.inputSchema.properties?.mime?.enum;
  assert.ok(attachmentFormats?.includes('application/pdf'));
  assert.ok(attachmentFormats?.includes('application/vnd.openxmlformats-officedocument.wordprocessingml.document'));
  assert.ok(attachmentFormats?.includes('application/vnd.openxmlformats-officedocument.spreadsheetml.sheet'));
  assert.equal(tools.find(tool => tool.name === 'wechat_get_media')?.inputSchema.properties?.downloadLink?.type, 'boolean');
  assert.ok(tools.find(tool => tool.name === 'wechat_get_media')?.outputSchema.properties?.assets?.items?.properties
    ?.downloadAvailability?.enum?.includes('requestable'));
  assert.equal(tools.find(tool => tool.name === 'wechat_get_media_batch')?.annotations?.readOnlyHint, true);
  assert.equal(tools.find(tool => tool.name === 'wechat_get_media_batch')?.inputSchema.properties?.maxTranscripts?.maximum, 6);
  for (const name of ['wechat_get_media', 'wechat_get_media_batch']) {
    assert.ok(tools.find(tool => tool.name === name)?.inputSchema.properties?.output?.enum?.includes('text'));
    assert.ok(tools.find(tool => tool.name === name)?.inputSchema.properties?.speechLanguage?.enum?.includes('zh'));
  }
  assert.equal(tools.find(tool => tool.name === 'wechat_get_media')?.inputSchema.properties?.pdfPage?.type, 'integer');
  assert.equal(tools.find(tool => tool.name === 'wechat_get_media_batch')?.inputSchema.properties?.messages?.items?.properties?.pdfPage?.type, 'integer');
  assert.equal(tools.find(tool => tool.name === 'wechat_get_media')?.inputSchema.properties?.videoStartSeconds?.type, 'integer');
  assert.equal(tools.find(tool => tool.name === 'wechat_get_media_batch')?.inputSchema.properties?.messages?.items?.properties?.videoStartSeconds?.type, 'integer');
  assert.equal(tools.find(tool => tool.name === 'wechat_get_media')?.inputSchema.properties?.officeImagePage?.type, 'integer');
  assert.equal(tools.find(tool => tool.name === 'wechat_get_media')?.inputSchema.properties?.officeImageOcr?.type, 'boolean');
  assert.equal(tools.find(tool => tool.name === 'wechat_get_media_batch')?.inputSchema.properties?.messages?.items?.properties?.officeImagePage?.type, 'integer');
  const draftTool = tools.find(tool => tool.name === 'wechat_test_chat_attachment');
  assert.equal(draftTool?.annotations?.readOnlyHint, true);
  const uiUri = draftTool._meta.ui.resourceUri;
  const { contents: [draftUi] } = await client.readResource({ uri: uiUri });
  assert.equal(draftUi.mimeType, 'text/html;profile=mcp-app');
  const draft = await client.callTool({ name: draftTool.name, arguments: {} });
  assert.ok(!draft.isError);
  assert.deepEqual(draft.content.map(part => part.type), ['text']);
  assert.deepEqual(draft.structuredContent, { synthetic: true, filename: 'stickos-draft-sample.pdf', mimeType: 'application/pdf' });
  const { contents: [draftPdf] } = await client.readResource({ uri: 'stickos://synthetic/chat-draft/stickos-draft-sample.pdf' });
  assert.equal(draftPdf.blob, draft._meta.syntheticPdf);
  assert.equal(Buffer.from(draftPdf.blob, 'base64').subarray(0, 5).toString(), '%PDF-');
  const appProbe = await client.callTool({ name: draftTool.name, arguments: { viaAppTool: true } });
  assert.equal(appProbe.structuredContent.viaAppTool, true);
  assert.equal(appProbe._meta?.syntheticPdf, undefined);
  const imageProbe = await client.callTool({ name: draftTool.name, arguments: { kind: 'image', viaAppTool: true } });
  assert.deepEqual(imageProbe.structuredContent, { synthetic: true, filename: 'wechat-media-sample.png', mimeType: 'image/png', viaAppTool: true });
  assert.equal(imageProbe._meta?.syntheticImage, undefined);
  const mixed = await client.callTool({ name: draftTool.name, arguments: { kind: 'mixed', viaAppTool: true } });
  assert.deepEqual(mixed.structuredContent, { synthetic: true, fileCount: 2, viaAppTool: true });
  assert.equal(mixed._meta?.files, undefined);
  const prepareDraft = tools.find(tool => tool.name === 'wechat_prepare_chat_attachment');
  const prepareBatch = tools.find(tool => tool.name === 'wechat_prepare_chat_attachments');
  const claimDraft = tools.find(tool => tool.name === 'wechat_claim_chat_attachment');
  assert.equal(prepareDraft?._meta?.ui?.resourceUri, 'ui://stickos/wechat-attachment-approval-v19.html');
  assert.equal(prepareBatch?._meta?.ui?.resourceUri, 'ui://stickos/wechat-attachment-batch-v16.html');
  assert.equal(prepareDraft?.inputSchema?.properties?.downloadIfNeeded?.type, 'boolean');
  assert.equal(prepareBatch?.inputSchema?.properties?.files?.items?.properties?.downloadIfNeeded?.type, 'boolean');
  assert.ok(prepareDraft?.outputSchema?.properties?.mimeType?.enum?.includes('application/vnd.openxmlformats-officedocument.wordprocessingml.document'));
  assert.equal(prepareBatch?.outputSchema?.properties?.delivery?.const, 'model_context');
  assert.ok(prepareDraft?.outputSchema?.properties?.mimeType?.enum?.includes('audio/wav'));
  assert.ok(prepareDraft?.outputSchema?.properties?.mimeType?.enum?.includes('image/apng'));
  assert.equal(prepareDraft?.inputSchema?.properties?.stickerFrames?.type, 'boolean');
  assert.equal(prepareBatch?.outputSchema?.properties?.transcriptCount?.maximum, 2);
  assert.ok(prepareDraft?.outputSchema?.properties?.mimeType?.enum?.includes('video/mp4'));
  assert.equal(prepareBatch?.outputSchema?.properties?.videoPreview?.const, true);
  assert.equal(prepareBatch?.outputSchema?.properties?.pdfPagePreview?.const, true);
  assert.equal(prepareDraft?.inputSchema?.properties?.videoStartSeconds?.maximum, 3600);
  assert.equal(prepareDraft?.inputSchema?.properties?.pdfPageCount?.maximum, 2);
  assert.equal(prepareDraft?.inputSchema?.properties?.officeImageIndex?.type, 'integer');
  assert.deepEqual(claimDraft?._meta?.ui?.visibility, ['app']);
  const unlinked = await client.callTool({ name: prepareDraft.name, arguments: {
    chatId: 'unlinked-fixture', messageId: 'synthetic', assetId: 'synthetic',
  } });
  assert.equal(unlinked.structuredContent?.error, 'unsupported_client');
  const mediaSample = tools.find(tool => tool.name === 'wechat_test_media_output');
  assert.equal(mediaSample?.annotations?.readOnlyHint, true);
  assert.ok(mediaSample?.inputSchema.properties?.output?.enum?.includes('text'));
  assert.equal(mediaSample?.inputSchema.properties?.transcribe?.type, 'boolean');
  assert.equal(mediaSample?.inputSchema.properties?.speechStartSeconds?.type, 'integer');
  assert.ok(['doc', 'xls', 'docx', 'xlsx', 'video', 'pdf', 'forwarded'].every(value => mediaSample?.inputSchema.properties?.kind?.enum?.includes(value)));
  for (const [kind, marker] of [['docx', 'STICKOS OFFICE 9137'], ['xlsx', 'STICKOS SHEET 6248']]) {
    const sample = await client.callTool({ name: mediaSample.name, arguments: { kind, output: 'text' } });
    assert.ok(!sample.isError);
    assert.equal(sample.structuredContent?.analysis?.state, 'ready');
    assert.ok(sample.structuredContent?.analysis?.text.includes(marker));
    const visual = await client.callTool({ name: mediaSample.name, arguments: { kind, officeImagePage: 2, officeImageOcr: true } });
    assert.ok(!visual.isError);
    assert.deepEqual(visual.content.map(part => part.type), ['text', 'image']);
    assert.equal(visual.content[1].mimeType, 'image/jpeg');
    assert.equal(visual.structuredContent.analysis.officeImages.nextPage, null);
    assert.ok(visual.structuredContent.analysis.officeImages.items[0].ocr);
  }
  const forwarded = await client.callTool({ name: mediaSample.name, arguments: { kind: 'forwarded' } });
  assert.ok(!forwarded.isError);
  assert.equal(forwarded.structuredContent?.forwarded?.entries?.[0]?.entries?.[1]?.attachment?.reason, 'native_summary_no_asset_id');
  const channels = await client.callTool({ name: mediaSample.name, arguments: { kind: 'channels' } });
  assert.ok(!channels.isError);
  assert.equal(channels.structuredContent?.card?.video?.source, 'wechat_channels');
  assert.equal(channels.structuredContent?.card?.link?.durationSeconds, 96);
  const special = await client.callTool({ name: mediaSample.name, arguments: { kind: 'special-messages' } });
  assert.ok(!special.isError);
  const cards = special.structuredContent?.cards;
  assert.deepEqual(cards?.map(card => card.kind), ['announcement', 'file_upload_notice', 'location', 'location', 'text']);
  assert.equal(cards[1].notice.transferStatus, 'unconfirmed');
  assert.equal(cards[2].location.coordinateSystem, 'unknown');
  assert.equal(cards[3].notice.liveLocationAvailable, false);
  for (const [kind, mimeType] of [['image', 'image/png'], ['audio', 'audio/wav']]) {
    const sample = await client.callTool({ name: mediaSample.name, arguments: { kind } });
    assert.ok(!sample.isError);
    assert.deepEqual(sample.structuredContent, { synthetic: true, kind, contentIndex: 1 });
    assert.equal(sample.content[1].type, kind);
    assert.equal(sample.content[1].mimeType, mimeType);
    assert.ok(Buffer.from(sample.content[1].data, 'base64').length > 0);
  }
  const pdf = await client.callTool({ name: mediaSample.name, arguments: { kind: 'pdf' } });
  assert.ok(!pdf.isError);
  assert.deepEqual(pdf.structuredContent, { synthetic: true, kind: 'pdf', contentIndex: 1 });
  assert.equal(pdf.content[1].type, 'resource');
  assert.equal(pdf.content[1].resource.mimeType, 'application/pdf');
  assert.equal(Buffer.from(pdf.content[1].resource.blob, 'base64').subarray(0, 5).toString(), '%PDF-');
  const pdfText = await client.callTool({ name: mediaSample.name, arguments: { kind: 'pdf', output: 'text' } });
  assert.ok(!pdfText.isError);
  assert.deepEqual(pdfText.content.map(part => part.type), ['text']);
  assert.equal(pdfText.structuredContent?.analysis?.text, 'JUNIPER KEY 741963');
  const page = await client.callTool({ name: mediaSample.name, arguments: { kind: 'pdf', pdfPage: 2 } });
  assert.ok(!page.isError);
  assert.deepEqual(page.structuredContent?.pdfPage, { number: 2, nextPage: 3 });
  assert.equal(page.structuredContent?.pageCount, 3);
  assert.equal(page.structuredContent?.analysis?.pageRenderState, 'ready');
  assert.equal(page.structuredContent?.analysis?.text, undefined);
  assert.deepEqual(page.content.map(part => part.type), ['text', 'image']);
  assert.equal(page.content[1].mimeType, 'image/jpeg');
  const lastPage = await client.callTool({ name: mediaSample.name, arguments: { kind: 'pdf', pdfPage: 3, output: 'text' } });
  assert.ok(!lastPage.isError);
  assert.deepEqual(lastPage.structuredContent?.pdfPage, { number: 3, nextPage: null });
  assert.deepEqual(lastPage.content.map(part => part.type), ['text']);
  assert.match(lastPage.structuredContent?.analysis?.text, /MAPLE DESK 935827/i);
  const pageGroup = await client.callTool({ name: mediaSample.name, arguments: { kind: 'pdf', pdfPage: 2, pdfPageCount: 2 } });
  assert.ok(!pageGroup.isError);
  assert.deepEqual(pageGroup.structuredContent?.pdfPage, { number: 2, nextPage: null });
  assert.deepEqual(pageGroup.structuredContent?.pdfPages.map(page => [page.number, page.contentIndex]), [[2, 1], [3, 2]]);
  assert.deepEqual(pageGroup.content.map(part => part.type), ['text', 'image', 'image']);
  assert.deepEqual(pageGroup.content[1], page.content[1]);
  assert.notEqual(pageGroup.content[2].data, page.content[1].data);
  const largePage = await client.callTool({ name: mediaSample.name, arguments: { kind: 'pdf', pdfPage: 1, largePdf: true } });
  assert.ok(!largePage.isError);
  assert.equal(largePage.structuredContent?.sourceByteLength, 32 * 1024 * 1024);
  assert.deepEqual(largePage.structuredContent?.pdfPage, { number: 1, nextPage: null });
  assert.equal(largePage.structuredContent?.analysis?.pageRenderState, 'ready');
  assert.equal(largePage.structuredContent?.analysis?.text, undefined);
  assert.deepEqual(largePage.content.map(part => part.type), ['text', 'image']);
  const transcript = await client.callTool({ name: mediaSample.name, arguments: { kind: 'audio', output: 'text' } });
  assert.ok(!transcript.isError);
  assert.equal(transcript.content.length, 1);
  assert.equal(transcript.content[0].type, 'text');
  assert.equal(transcript.structuredContent?.analysis?.state, 'ready');
  assert.match(transcript.structuredContent.analysis.text, /orange.*wooden stairs/i);
  const visualWindow = await client.callTool({ name: mediaSample.name, arguments: { kind: 'video', videoStartSeconds: 45 } });
  assert.ok(!visualWindow.isError);
  assert.deepEqual(visualWindow.structuredContent.analysis.videoSegment, { startSeconds: 45, endSeconds: 60, nextStartSeconds: null });
  assert.deepEqual(visualWindow.structuredContent.frameTimes, [45, 52.5]);
  assert.deepEqual(visualWindow.content.map(part => part.type), ['text', 'image', 'image']);
  assert.equal(visualWindow.structuredContent.analysis.subtitles, undefined);
  const textWindow = await client.callTool({ name: mediaSample.name, arguments: { kind: 'video', videoStartSeconds: 45, output: 'text' } });
  assert.ok(!textWindow.isError);
  assert.deepEqual(textWindow.content.map(part => part.type), ['text']);
  assert.deepEqual(textWindow.structuredContent.analysis.subtitles.cues.map(cue => cue.startSeconds), [45, 50]);
  assert.match(textWindow.structuredContent.analysis.frameOcr[0].text, /END CEDAR 907314/);
  if (existsSync(new URL('../runtime/sensevoice/model.int8.onnx', import.meta.url))) {
    const mandarin = await client.callTool({ name: mediaSample.name, arguments: { kind: 'audio', output: 'text', speechLanguage: 'zh' } });
    assert.ok(!mandarin.isError);
    assert.deepEqual(mandarin.content.map(part => part.type), ['text']);
    assert.equal(mandarin.structuredContent?.analysis?.state, 'ready');
    assert.equal(mandarin.structuredContent.analysis.method, 'sensevoice');
    assert.match(mandarin.structuredContent.analysis.text, /周四.*蓝色文件夹.*二楼办公室/);
  }
  if (existsSync(new URL('../runtime/legacy-office/xlrd/__init__.py', import.meta.url))) {
    for (const [kind, expected] of [['doc', /周五交图书借阅表/], ['xls', /A2 图书借阅表\tB2 周五\tC2 3/]]) {
      const sample = await client.callTool({ name: mediaSample.name, arguments: { kind } });
      assert.ok(!sample.isError);
      assert.deepEqual(sample.content.map(part => part.type), ['text']);
      assert.equal(sample.structuredContent?.analysis?.state, 'ready');
      assert.equal(sample.structuredContent.analysis.method, kind);
      assert.match(sample.structuredContent.analysis.text, expected);
    }
  }
  const video = await client.callTool({ name: mediaSample.name, arguments: { kind: 'video', output: 'text' } });
  assert.ok(!video.isError);
  assert.deepEqual(video.content.map(part => part.type), ['text']);
  assert.deepEqual(video.structuredContent.frameTimes, [0, 2]);
  assert.equal(video.structuredContent.analysis.subtitles.state, 'unavailable');
  assert.deepEqual(video.structuredContent.analysis.frameOcr.map(frame => frame.state), ['ready', 'ready']);
  assert.match(video.structuredContent.analysis.frameOcr[0].text.replace(/\s/g, ''), /周三带科学记录本/);
  assert.match(video.structuredContent.analysis.frameOcr[1].text.replace(/\s/g, ''), /第二节到实验室/);
  if (existsSync(new URL('../runtime/sensevoice/model.int8.onnx', import.meta.url))) {
    const readSpeechSegment = async speechStartSeconds => {
      const spoken = await client.callTool({ name: mediaSample.name,
        arguments: { kind: 'video', output: 'text', transcribe: true, speechLanguage: 'zh', speechStartSeconds } });
      assert.ok(!spoken.isError);
      assert.deepEqual(spoken.content.map(part => part.type), ['text']);
      assert.equal(spoken.structuredContent.analysis.hasAudio, true);
      assert.equal(spoken.structuredContent.analysis.subtitles.state, 'unavailable');
      const result = spoken.structuredContent.analysis.audioTranscript;
      assert.equal(result.state, 'ready');
      assert.equal(result.method, 'sensevoice');
      return result;
    };
    const first = await readSpeechSegment(0);
    assert.match(first.text, /红色笔记本放在讲台/);
    assert.deepEqual(first.segment, { startSeconds: 0, durationSeconds: 45, nextStartSeconds: 45 });
    const last = await readSpeechSegment(first.segment.nextStartSeconds);
    assert.match(last.text, /学校图书馆集合/);
    assert.equal(last.segment.startSeconds, 45);
    assert.equal(last.segment.nextStartSeconds, null);
  }
  const mediaOutput = tools.find(tool => tool.name === 'wechat_get_media')?.outputSchema?.properties;
  assert.equal(mediaOutput?.downloadState?.enum?.includes('running'), true);
  assert.equal(mediaOutput?.representation?.const, 'preview');
  assert.equal(mediaOutput?.playback?.properties?.assetId?.type, 'string');
  assert.equal(tools.find(tool => tool.name === 'wechat_request_media_download')?.annotations?.readOnlyHint, false);
  const sendStatus = tools.find(tool => tool.name === 'wechat_get_send_status');
  assert.equal(sendStatus?.annotations?.readOnlyHint, true);
  assert.equal(sendStatus?.outputSchema?.properties?.receiptUrl?.type, 'string');
  assert.equal(sendStatus?.outputSchema?.properties?.deliveryStatus?.enum?.includes('sent'), true);
  assert.ok(sendStatus?.outputSchema?.properties?.sent);
  assert.match(sendStatus?.outputSchema?.properties?.message?.description ?? '', /读出/);
  const sendTool = tools.find(tool => tool.name === 'wechat_send_message');
  assert.equal(sendTool?.annotations?.readOnlyHint, false);
  assert.equal(sendTool?.annotations?.idempotentHint, true);
  assert.equal(sendTool?.outputSchema?.properties?.chatId?.type, 'string');
  assert.equal(sendTool?.outputSchema?.properties?.ownerConfirmationRequired?.type, 'boolean');
  assert.equal(sendTool?.outputSchema?.properties?.retryAt?.type, 'string');
  assert.equal(sendTool?.outputSchema?.properties?.replayed?.const, true);
  assert.equal(sendTool?.inputSchema?.properties?.requireDirect?.type, 'boolean');
  const sendInstructions = client.getInstructions() ?? '';
  assert.match(sendInstructions, /长期授权.{0,8}直接发普通文本/);
  assert.match(sendInstructions, /ChatGPT 卡片或受信客户端.*回复「确认发送」/);
  const sendPolicy = tools.find(tool => tool.name === 'wechat_list_send_whitelist');
  assert.equal(sendPolicy?.inputSchema?.properties?.chatId?.type, 'string');
  assert.equal(sendPolicy?.outputSchema?.properties?.directTextAuthorized?.type, 'boolean');
  assert.equal(sendPolicy?.outputSchema?.properties?.textSendAvailability?.enum?.includes('wechat_unavailable'), true);
  const browserUpload = tools.find(tool => tool.name === 'wechat_request_attachment_upload');
  assert.equal(browserUpload?.annotations?.readOnlyHint, false);
  assert.equal(browserUpload?.outputSchema?.properties?.maxUploadBytes?.type, 'object');
  assert.equal(tools.find(tool => tool.name === 'wechat_list_unread')?.inputSchema.properties?.includeTotal?.type, 'boolean');
  assert.equal(tools.find(tool => tool.name === 'wechat_list_unread')?.inputSchema.properties?.chatId?.type, 'string');
  assert.equal(tools.find(tool => tool.name === 'wechat_list_chats')?.inputSchema.properties?.includePreview?.type, 'boolean');
  for (const name of ['wechat_get_messages', 'wechat_search_messages']) {
    assert.deepEqual(tools.find(tool => tool.name === name)?.inputSchema.properties?.source?.enum, ['native', 'retained', 'recalled']);
  }
  const dateSearch = tools.find(tool => tool.name === 'wechat_search_messages');
  assert.ok(dateSearch?.inputSchema.properties?.date);
  assert.equal(dateSearch?.inputSchema.properties?.timeZone?.type, 'string');
  assert.ok(dateSearch?.inputSchema.properties?.kinds?.items?.enum?.includes('forwarded'));
  assert.equal(tools.find(tool => tool.name === 'wechat_get_messages')?.inputSchema.properties?.quoteOf?.type, 'string');
  const missingQuote = await client.callTool({ name: 'wechat_get_messages', arguments: {
    chatId: 'filehelper', quoteOf: 'stickos-release-synthetic-quote-031',
  } });
  assert.equal(missingQuote.isError, true);
  assert.equal(missingQuote.structuredContent?.error, 'quote_not_available');

  async function tool(name, args = {}) {
    const result = await client.callTool({ name, arguments: args });
    assert.equal(result.isError === true, false, 'read-only call ' + name);
    const data = JSON.parse(result.content[0].text);
    assert.deepEqual(result.structuredContent, data);
    return data;
  }
  const status = await tool('wechat_get_connection_status');
  assert.equal(status.state, 'online');
  assert.equal(status.identityVerified, true);
  assert.equal(status.loginAvailable, false);
  const capabilities = await gateway.wechatAccounts.primary.api.json('/capabilities');
  assert.ok(capabilities.mediaUploadMaxBytes >= 32 * 1024 * 1024);
  assert.ok(capabilities.mediaSendMaxBytes.file >= 32 * 1024 * 1024);
  assert.ok(capabilities.mediaSendMaxBytes.image >= 25 * 1024 * 1024 - 17);
  assert.equal(status.pendingMessageReads, 0);
  assert.equal(status.pdfAttachmentsAvailable, true);
  assert.equal(status.notifications.state, 'disabled');
  const chats = await tool('wechat_list_chats', { limit: 1 });
  assert.ok(chats.items.every(item => !item.lastMessage || !Object.hasOwn(item.lastMessage, 'text')));
  const compact = await tool('wechat_search_messages', { keyword: 'stickos-release-check-no-match-f25b9a', limit: 1, compact: true });
  assert.equal(compact.compact, true);
  assert.deepEqual(compact.items, []);
  assert.equal(compact.historyCoverage.pagination, 'exhausted');
  assert.ok(compact.historyCoverage.pagesScanned >= 1);
  assert.equal(compact.historyCoverage.remoteSyncedThrough, null);
  assert.ok(Number.isSafeInteger(compact.historyCoverage.listenedEventsAfter));
  const archive = await tool('wechat_search_messages', { source: 'retained', keyword: 'stickos-release-check-no-match-f25b9a', limit: 1 });
  assert.deepEqual(archive.items, []);
  assert.equal(archive.scope, 'retained_wechat_archive');
  const recalled = await tool('wechat_get_messages', { source: 'recalled', chatId: 'filehelper', limit: 1 });
  assert.deepEqual(recalled.items, []);
  assert.equal(recalled.scope, 'recalled_wechat_copy');
  const oneDay = await tool('wechat_search_messages', { source: 'retained', chatId: 'stickos-release-synthetic-day-035', date: '2000-01-01',
    kinds: ['forwarded', 'file'] });
  assert.deepEqual(oneDay.day, { date: '2000-01-01', timeZone: 'Asia/Shanghai' });
  assert.deepEqual(oneDay.kinds, ['file', 'forwarded']);
  assert.deepEqual(oneDay.items, []);
  const unread = await tool('wechat_list_unread', { limit: 1, includeTotal: true });
  assert.equal(typeof unread.totals.complete, 'boolean');
  assert.equal(unread.perMessageStatusAvailable, false);
  assert.equal(tools.find(tool => tool.name === 'wechat_list_groups')?.inputSchema.properties?.query?.type, 'string');
  const groups = await tool('wechat_list_groups', { query: 'stickos-no-such-group-acceptance-e8b895c34', limit: 1 });
  assert.deepEqual(groups.items, []);
  assert.ok(Object.keys(groups).every(key => ['items', 'nextCursor', 'coverage'].includes(key)));
  if (groups.coverage) assert.deepEqual(Object.keys(groups.coverage), ['partial']);
  const missing = await client.callTool({ name: 'wechat_get_contact', arguments: { contactId: 'stickos-no-such-contact-a0337f5b' } });
  assert.equal(missing.isError, true);
  assert.equal(missing.structuredContent?.error, 'not_found');
  assert.deepEqual(missing.structuredContent, JSON.parse(missing.content[0].text));
  const retention = await tool('wechat_get_retention_status');
  assert.equal(retention.archivePolicy, 'new_messages_after_consent');
  assert.equal(typeof retention.nativeAutoDownloadMaxBytes, 'number');
  assert.equal(retention.nativeAutoDownloadMaxBytes, await gateway.wechatAccounts.primary.api.autoDownloadLimit());
  const eventCursor = Number.MAX_SAFE_INTEGER;
  assert.deepEqual(await tool('wechat_list_events', { after: eventCursor, limit: 1 }), { items: [], nextCursor: eventCursor });
  assert.deepEqual(await tool('wechat_list_events', { after: eventCursor, limit: 1, inboundOnly: true }), {
    items: [], nextCursor: eventCursor, through: eventCursor, hasMore: false,
  });
  assert.equal(status.mcpEvents.ordinaryChatTool, 'wechat_list_events');
  assert.equal(status.mcpEvents.active, 0);
  assert.equal(retention.messages, 0);
  assert.equal(retention.retainedMessages, 0);
  assert.deepEqual(retention.stagingUploads, { pending: 0, overdue: 0, unconfirmed: 0, lastUnconfirmedAt: null });
  const whitelist = await tool('wechat_list_send_whitelist');
  assert.deepEqual([...whitelist.chatIds].sort(), [...live.wechat.sendWhitelist].sort());
  assert.ok(whitelist.recipients.every(item => item.mode === 'approval'));
  assert.equal(whitelist.clientSendAuthorized, false);
  if (whitelist.chatIds.length) {
    const policy = await tool('wechat_list_send_whitelist', { chatId: whitelist.chatIds[0] });
    assert.equal(policy.mode, 'approval');
    assert.equal(policy.directTextAuthorized, false);
    assert.equal(policy.textSendAvailability, 'send_scope_required');
  }
  modern = new ModernClient({ name: 'stickos-modern-release-check', version: '1.0.0' },
    { versionNegotiation: { mode: { pin: '2026-07-28' } } });
  await modern.connect(new ModernTransport(new URL(resource), { requestInit: { headers: { Authorization: 'Bearer ' + access_token } } }));
  assert.equal(modern.getProtocolEra(), 'modern');
  const modernTools = (await modern.listTools()).tools;
  assert.deepEqual(modernTools.map(item => item.name).sort(), tools.map(item => item.name).sort());
  const modernSend = modernTools.find(tool => tool.name === 'wechat_send_message');
  assert.equal(modernSend?.description, sendTool?.description);
  assert.equal(modernSend?.outputSchema?.properties?.ownerConfirmationRequired?.type, 'boolean');
  assert.equal(modernSend?.outputSchema?.properties?.replayed?.const, true);
  const modernStatus = await modern.callTool({ name: 'wechat_get_connection_status', arguments: {} });
  assert.equal(modernStatus.structuredContent?.state, 'online');
  assert.equal(modernStatus.structuredContent?.identityVerified, true);
  console.log(`Existing native WeChat verified online. ${tools.length} tools, OAuth, mobile entry and read-only calls passed.`);
  console.log('MCP 2026-07-28 and legacy clients used the same OAuth resource and matched the read-only tool inventory.');
  console.log('Native attachment automatic download limit: ' + retention.nativeAutoDownloadMaxBytes + ' bytes.');
} catch (error) {
  const line = /verify-wechat-origin\.mjs:(\d+):\d+/.exec(error?.stack ?? '')?.[1];
  console.error('WeChat stage verification failed:', error instanceof Error && error.code === 'ERR_ASSERTION'
    ? 'an expected status or capability was not observed' + (line ? ' at line ' + line : '') : (error?.name ?? 'Error'));
  process.exitCode = 1;
} finally {
  await modern?.close();
  await client?.close();
  const closed = once(server, 'close');
  server.close();
  server.closeAllConnections();
  await closed;
  gateway?.close();
  await rm(temporary, { recursive: true, force: true });
}
