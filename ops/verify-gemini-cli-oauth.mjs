import assert from 'node:assert/strict';
import { createHash, randomBytes, randomInt } from 'node:crypto';
import { once } from 'node:events';
import { existsSync } from 'node:fs';
import { mkdtemp, readFile, realpath, rm, stat } from 'node:fs/promises';
import { createServer } from 'node:http';
import { tmpdir } from 'node:os';
import { dirname, isAbsolute, join, relative, sep } from 'node:path';
import { pathToFileURL } from 'node:url';
import { hubSchema, writeNewPrivateFile } from '../dist/config.js';
import { base32Encode, hashMasterPassword, newRecoveryCode, newToken, recoveryHash, totpAtStep } from '../dist/credentials.js';
import { createHub } from '../dist/main.js';

const bundle = process.argv[2];
assert.ok(bundle && isAbsolute(bundle), 'Supply an absolute path to the installed Gemini CLI OAuth bundle');
const renderPdfPages = process.argv[3] === '--pdf-pages';
assert.ok(process.argv.length === (renderPdfPages ? 4 : 3), 'Expected only the bundle path and optional --pdf-pages');
process.umask(0o077);
const temporary = await realpath(tmpdir());
const root = await mkdtemp(join(temporary, 'stickos-gemini-oauth-'));
assert.equal(dirname(root), temporary);
const server = createServer();
let hub;
let client;
try {
  // Keep synthetic credentials out of the user's Gemini home and system keychain.
  process.env.GEMINI_CLI_HOME = root;
  process.env.GEMINI_FORCE_ENCRYPTED_FILE_STORAGE = 'false';
  const { McpClient, MCPOAuthTokenStorage, MCPOAuthProvider, generatePKCEParams, buildAuthorizationUrl,
    exchangeCodeForToken } = await import(pathToFileURL(bundle).href);
  assert.ok([McpClient, MCPOAuthTokenStorage, MCPOAuthProvider, generatePKCEParams, buildAuthorizationUrl,
    exchangeCodeForToken].every(value => typeof value === 'function'), 'The Gemini CLI bundle must export its MCP client and OAuth helpers');
  for (let attempt = 0; attempt < 12; attempt++) {
    try {
      server.listen(randomInt(49152, 65536), '127.0.0.1');
      await once(server, 'listening');
      break;
    } catch (error) {
      if (attempt === 11 || !['EADDRINUSE', 'EACCES'].includes(error.code)) throw error;
    }
  }
  const port = server.address().port;
  const origin = 'http://127.0.0.1:' + port;
  const endpoint = origin + '/wechat/mcp';
  const accountId = 'synthetic-cli-profile';
  const nativeToken = newToken();
  const nativeBase = '/synthetic-native/accounts/' + accountId;
  const tokenFile = join(root, 'synthetic-native.token');
  const keyFile = join(root, 'synthetic-vault.key');
  writeNewPrivateFile(tokenFile, nativeToken);
  writeNewPrivateFile(keyFile, newToken());
  const config = hubSchema.parse({
    publicOrigin: origin, port, statePath: join(root, 'state.db'),
    wechat: { accountId, endpoint: origin + '/synthetic-native', tokenFile,
      management: { keyFile, dataDir: join(root, 'vault'), pollMs: 60000 } },
    upstreams: [{ name: 'isolatedapp', label: 'Isolated companion', endpoint: origin + '/unused-upstream', scope: 'fixture:read' }],
  });
  const secret = base32Encode(randomBytes(20));
  let now = Date.now();
  const contextImage = await readFile(new URL('./wechat-media-sample.png', import.meta.url));
  const contextVoice = await readFile(new URL('./wechat-media-sample.wav', import.meta.url));
  const attachments = [
    { id: 'fixture-context-photo', type: 3, kind: 'image', filename: 'fixture.png', contentType: 'image/png', bytes: contextImage },
    { id: 'fixture-context-document', type: 49, kind: 'file', filename: 'fixture.txt', contentType: 'text/plain',
      bytes: Buffer.from('a'.repeat(12_000) + '\nSynthetic continuation marker.') },
    { id: 'fixture-context-voice', type: 34, kind: 'voice', filename: 'fixture.wav', contentType: 'audio/wav', bytes: contextVoice },
  ].map(({ id, type, bytes, ...file }, index) => ({ bytes,
    message: { id, accountId, threadId: 'filehelper', type, body: null, createdAt: new Date(now + index).toISOString(),
      ...(type === 49 ? { appMessageType: 6 } : {}) },
    asset: { id: id + '-asset', accountId, messageId: id, variant: file.kind === 'voice' ? 'normal' : 'original',
      state: 'available', byteLength: bytes.length,
      sha256: createHash('sha256').update(bytes).digest('hex'), ...file },
  }));
  const pendingMessage = { ...attachments[0].message, id: 'fixture-pending-photo' };
  const pendingAsset = { id: 'fixture-standard-image', accountId, messageId: pendingMessage.id, kind: 'image',
    variant: 'standard', state: 'pending', advertisedByteLength: contextImage.length };
  let prematureTransfers = 0;
  hub = createHub(config, {
    version: 1, totpSecret: secret, tokenSecret: newToken(), masterPasswordHash: hashMasterPassword(newToken()),
    requireMasterPassword: false, recoveryCodeHashes: Array.from({ length: 8 }, () => recoveryHash(newRecoveryCode())),
  }, () => now);
  server.on('request', async (req, res) => {
    const request = new URL(req.url, origin);
    if (!request.pathname.startsWith('/synthetic-native/')) return hub.app(req, res);
    if (req.headers.authorization !== 'Bearer ' + nativeToken) return res.writeHead(403).end();
    res.setHeader('Content-Type', 'application/json');
    if (request.pathname === nativeBase) {
      return res.end(JSON.stringify({ id: accountId, ownUsername: 'synthetic-owner', authenticated: true, connection: 'online' }));
    }
    if (request.pathname === nativeBase + '/threads') {
      const lastPage = request.searchParams.get('cursor') === 'fixture-unread-page-2';
      return res.end(JSON.stringify({ sourceGeneration: 'fixture-unread-generation', coverage: { partial: true },
        items: [{ id: lastPage ? 'synthetic-class' : 'filehelper', accountId, unreadCount: lastPage ? 7 : 3 }],
        nextCursor: lastPage ? null : 'fixture-unread-page-2' }));
    }
    if (request.pathname === nativeBase + '/threads/filehelper/messages') {
      return res.end(JSON.stringify({ items: attachments.map(fixture => fixture.message).reverse(), nextCursor: null }));
    }
    const pendingPath = nativeBase + '/messages/' + pendingMessage.id;
    if (request.pathname === pendingPath) return res.end(JSON.stringify(pendingMessage));
    if (request.pathname === pendingPath + '/media') return res.end(JSON.stringify({ items: [pendingAsset] }));
    if (request.pathname === pendingPath + '/media-transfers') prematureTransfers++;
    const message = attachments.find(fixture => request.pathname === nativeBase + '/messages/' + fixture.message.id);
    if (message) return res.end(JSON.stringify(message.message));
    if (req.method === 'POST' && request.pathname === nativeBase + '/media/lookup') {
      const { messageIds } = await new Response(req).json();
      return res.end(JSON.stringify({ items: messageIds.map(messageId => ({ messageId,
        assets: messageId === pendingMessage.id ? [pendingAsset] : attachments.filter(fixture => fixture.message.id === messageId).map(fixture => fixture.asset) })) }));
    }
    const media = attachments.find(fixture => request.pathname === nativeBase + '/media/' + fixture.asset.id + '/content');
    if (media) {
      res.setHeader('Content-Type', media.asset.contentType);
      return res.end(media.bytes);
    }
    res.writeHead(404).end('{}');
  });
  assert.equal((await fetch(endpoint, { method: 'HEAD' })).status, 401);

  const provider = new MCPOAuthProvider();
  const discovered = await provider.discoverOAuthFromMCPServer(endpoint);
  assert.ok(discovered?.issuer === origin && discovered?.registrationUrl === origin + '/oauth/register', 'OAuth discovery mismatch');
  assert.ok(discovered.authorizationResponseIssParameterSupported, 'The issuer callback parameter was not discovered');
  const resource = provider.buildResourceParam(endpoint);
  assert.ok(resource === endpoint, 'Gemini CLI resolved the wrong resource');
  const redirectUri = origin + '/fixture-cli-return';
  const registered = await provider.registerClient(discovered.registrationUrl, { redirectUri, scopes: ['wechat:read'] }, port, endpoint);
  assert.ok(registered.client_id, 'Dynamic registration did not return a client ID');
  const flow = { ...discovered, redirectUri, clientId: registered.client_id, scopes: ['wechat:read'] };
  const pkce = generatePKCEParams();
  const url = new URL(buildAuthorizationUrl(flow, pkce, port, resource));
  assert.ok(url.origin === origin && url.searchParams.get('code_challenge_method') === 'S256', 'Unexpected authorization URL');

  // Emulate the owner on the synthetic gateway. No production configuration is loaded.
  const form = await fetch(url);
  assert.equal(form.status, 200);
  const cookie = form.headers.get('set-cookie')?.split(';')[0];
  const interaction = /name="interaction" value="([^"]+)"/.exec(await form.text())?.[1];
  assert.ok(cookie && interaction, 'Authorization form was incomplete');
  const approval = await fetch(url.origin + url.pathname, {
    method: 'POST', redirect: 'manual', headers: { Origin: origin, Cookie: cookie },
    body: new URLSearchParams({ interaction, credential: totpAtStep(secret, Math.floor(now / 30_000)),
      factor: 'totp', action: 'approve' }),
  });
  assert.equal(approval.status, 303);
  const callback = new URL(approval.headers.get('location'));
  assert.ok(callback.origin + callback.pathname === redirectUri, 'The callback was sent to the wrong target');
  assert.ok(callback.searchParams.get('iss') === discovered.issuer && callback.searchParams.get('state') === pkce.state,
    'The callback did not preserve the issuer and state');
  const code = callback.searchParams.get('code');
  assert.ok(code, 'The callback omitted the authorization code');
  const tokens = await exchangeCodeForToken(flow, code, pkce.codeVerifier, port, resource);
  assert.ok(tokens.access_token && tokens.refresh_token && tokens.expires_in === 3600, 'OAuth token exchange did not return both tokens');
  const headers = { Authorization: 'Bearer ' + tokens.access_token, Accept: 'application/json, text/event-stream' };
  assert.equal((await fetch(origin + '/isolatedapp/mcp', { method: 'POST', headers })).status, 401);

  const name = 'stickos-fixture';
  const storage = new MCPOAuthTokenStorage();
  const storagePath = storage.getTokenFilePath();
  const localPath = relative(root, storagePath);
  assert.ok(localPath && !isAbsolute(localPath) && localPath !== '..' && !localPath.startsWith('..' + sep),
    'Gemini OAuth credentials must stay in the fixture directory');
  const initialToken = {
    accessToken: tokens.access_token, refreshToken: tokens.refresh_token, tokenType: 'Bearer',
    expiresAt: Date.now() + tokens.expires_in * 1000, scope: tokens.scope,
  };
  await storage.saveToken(name, initialToken, registered.client_id, discovered.tokenUrl, endpoint);
  if (process.platform !== 'win32') assert.equal((await stat(storagePath)).mode & 0o777, 0o600);

  const context = {
    sanitizationConfig: { enableEnvironmentVariableRedaction: true, allowedEnvironmentVariables: [], blockedEnvironmentVariables: [] },
    emitMcpDiagnostic(level) { if (level === 'error') throw new Error('Gemini CLI reported an MCP error'); },
  };
  const workspace = { getDirectories: () => [], onDirectoriesChanged: () => () => {} };
  client = new McpClient(name, { url: endpoint, type: 'http', timeout: 10000, trust: false, oauth: { enabled: true },
    includeTools: ['wechat_list_chats', 'wechat_list_unread', 'wechat_get_messages', 'wechat_get_media', 'wechat_get_media_batch', 'wechat_test_media_output'],
  }, workspace, context, false, '0.71.1');
  await client.connect();
  const tools = await client.discoverTools(context);
  assert.ok(tools.some(tool => tool.serverToolName === 'wechat_list_chats' && tool.isReadOnly), 'The read-only tool was not visible');
  const unread = tools.find(tool => tool.serverToolName === 'wechat_list_unread' && tool.isReadOnly);
  assert.ok(unread, 'Gemini CLI did not discover the unread tool');
  const unreadResult = await unread.build({ limit: 1, includeTotal: true }).execute({ abortSignal: AbortSignal.timeout(10000) });
  assert.ok(!unreadResult.error && Array.isArray(unreadResult.llmContent), 'Gemini CLI did not receive unread totals');
  const unreadText = unreadResult.llmContent.find(part => part.text?.includes('knownUnreadMessages'))?.text;
  const unreadContext = /^<untrusted_context(?: source="[\w-]+")?>\n([\s\S]+)\n<\/untrusted_context>$/.exec(unreadText ?? '');
  assert.ok(unreadContext, 'Gemini CLI did not deliver unread totals as untrusted data');
  const unreadTotals = JSON.parse(unreadContext[1]).totals;
  assert.deepEqual(unreadTotals, { complete: false, catalogueExhausted: true, scannedChats: 2,
    unknownCounts: 0, unreadChats: null, unreadMessages: null, knownUnreadChats: 2, knownUnreadMessages: 10,
    sourceCoveragePartial: true });
  const history = tools.find(tool => tool.serverToolName === 'wechat_get_messages' && tool.isReadOnly);
  assert.ok(history, 'Gemini CLI did not discover the conversation tool');
  const contextResult = await history.build({ chatId: 'filehelper', mediaContext: { transcribe: false } })
    .execute({ abortSignal: AbortSignal.timeout(10000) });
  assert.ok(!contextResult.error);
  const contextText = contextResult.llmContent.find(part => part.text?.includes('withMediaBlocks'))?.text;
  const contextJson = /^<untrusted_context(?: source="[\w-]+")?>\n([\s\S]+)\n<\/untrusted_context>$/.exec(contextText ?? '');
  assert.ok(contextJson, 'Gemini CLI did not deliver conversation coverage as untrusted data');
  const { mediaContext: coverage } = JSON.parse(contextJson[1]);
  assert.equal(coverage.withMediaBlocks, 2);
  assert.equal(coverage.withText, 1);
  assert.deepEqual(coverage.unreadMessageIds, []);
  assert.ok(coverage.degradedMessageIds.includes('fixture-context-document'));
  assert.equal(coverage.incomplete, true);
  assert.deepEqual(coverage.items.map(item => item.contentBlocks), [
    [{ contentIndex: 1, type: 'image', mimeType: 'image/png' }],
    undefined,
    [{ contentIndex: 2, type: 'audio', mimeType: 'audio/wav' }],
  ]);
  assert.ok(contextResult.llmContent.some(part => part.inlineData?.mimeType === 'image/png'
    && Buffer.from(part.inlineData.data, 'base64').equals(contextImage)));
  assert.ok(contextResult.llmContent.some(part => part.inlineData?.mimeType === 'audio/wav'
    && Buffer.from(part.inlineData.data, 'base64').equals(contextVoice)));
  console.log('Official Gemini CLI received typed conversation media receipts and byte-exact PNG and WAV content.');
  const selection = { chatId: 'filehelper', messageId: pendingMessage.id, assetId: pendingAsset.id };
  const nativeMediaBatch = tools.find(tool => tool.serverToolName === 'wechat_get_media_batch' && tool.isReadOnly);
  assert.ok(nativeMediaBatch, 'Gemini CLI did not discover the media batch tool');
  const pendingBatch = await nativeMediaBatch.build({ messages: [selection] }).execute({ abortSignal: AbortSignal.timeout(10000) });
  assert.ok(!pendingBatch.error && !pendingBatch.llmContent.some(part => part.inlineData));
  const batchText = pendingBatch.llmContent.find(part => part.text?.includes('open_approval_page'))?.text;
  const batchJson = /^<untrusted_context(?: source="[\w-]+")?>\n([\s\S]+)\n<\/untrusted_context>$/.exec(batchText ?? '');
  assert.ok(batchJson, 'Gemini CLI did not receive the batch recovery action');
  const [{ selected, contentBlocks }] = JSON.parse(batchJson[1]).items;
  assert.equal(contentBlocks, undefined);
  assert.deepEqual([selected.id, selected.downloadAvailability, selected.recovery, selected.imageQuality],
    [pendingAsset.id, 'owner_approval_required', 'open_approval_page', undefined]);
  console.log('Official Gemini CLI identified the approval action on a selected batch item without receiving any image bytes.');
  const nativeMedia = tools.find(tool => tool.serverToolName === 'wechat_get_media' && tool.isReadOnly);
  assert.ok(nativeMedia, 'Gemini CLI did not discover the native media tool');
  const pendingResult = await nativeMedia.build({ ...selection, downloadLink: true })
    .execute({ abortSignal: AbortSignal.timeout(10000) });
  assert.ok(!pendingResult.error && !pendingResult.llmContent.some(part => part.inlineData));
  const pendingText = pendingResult.llmContent.find(part => part.text?.includes('awaiting_approval'))?.text;
  const pendingJson = /^<untrusted_context(?: source="[\w-]+")?>\n([\s\S]+)\n<\/untrusted_context>$/.exec(pendingText ?? '');
  assert.ok(pendingJson, 'Gemini CLI did not receive the owner approval request');
  const pending = JSON.parse(pendingJson[1]);
  assert.deepEqual([pending.id, pending.messageId, pending.state, pending.ownerConfirmationRequired],
    [pendingAsset.id, pendingMessage.id, 'awaiting_approval', true]);
  const approvalUrl = new URL(pending.downloadUrl);
  assert.equal(approvalUrl.origin + approvalUrl.pathname, origin + '/wechat/manage');
  const managementLogin = await fetch(approvalUrl);
  assert.equal(managementLogin.status, 200);
  assert.match(managementLogin.headers.get('cache-control'), /no-store/);
  assert.match(await managementLogin.text(), /认证后可以查看并确认附件下载/);
  assert.equal(prematureTransfers, 0);
  console.log('Official Gemini CLI received a browser approval request for one exact uncached image and issued no native download.');
  const media = tools.find(tool => tool.serverToolName === 'wechat_test_media_output' && tool.isReadOnly);
  assert.ok(media, 'Gemini CLI did not discover the read-only fixture tool');
  async function readSample(input) {
    const result = await media.build(input).execute({ abortSignal: AbortSignal.timeout(12000) });
    assert.ok(!result.error && Array.isArray(result.llmContent), `Gemini CLI did not return model-ready parts for ${JSON.stringify(input)}`);
    return result.llmContent;
  }
  const channels = await readSample({ kind: 'channels' });
  assert.ok(channels.some(part => part.text?.includes('wechat_channels') && part.text.includes('周四带蓝色活页夹') &&
    /"durationSeconds":\s*96/.test(part.text)), 'Gemini CLI did not receive the fixture card');
  if (process.platform === 'linux') {
    for (const [kind, marker] of [['docx', 'STICKOS OFFICE 9137'], ['xlsx', 'STICKOS SHEET 6248']]) {
      const parts = await readSample({ kind, output: 'text' });
      assert.ok(parts.some(part => part.text?.includes(marker)), `Gemini CLI did not receive ${kind} text`);
    }
    console.log('Gemini CLI received synthetic DOCX and XLSX text in model-ready parts.');
    if (existsSync('/usr/bin/ffmpeg')) {
      for (const kind of ['docx', 'xlsx']) {
        for (const officeImagePage of [1, 2]) {
          const pictures = await readSample({ kind, officeImagePage });
          const images = pictures.filter(part => part.inlineData?.mimeType === 'image/jpeg');
          assert.equal(images.length, officeImagePage === 1 ? 2 : 1);
          assert.ok(images.every(part => Buffer.from(part.inlineData.data, 'base64').readUInt16BE(0) === 0xffd8));
          assert.ok(pictures.some(part => part.text?.includes('untrusted_context') && part.text.includes('officeImages')));
        }
      }
      console.log('Gemini CLI received all three embedded images from both synthetic Office packages.');
      const animation = await readSample({ kind: 'sticker-apng', output: 'multimodal' });
      const visual = animation.filter(part => part.inlineData?.mimeType === 'image/jpeg');
      const modelText = animation.find(part => part.text?.includes('stickerAnimation'))?.text ?? '';
      const result = /^<untrusted_context(?: source="[\w-]+")?>\n([\s\S]+)\n<\/untrusted_context>$/.exec(modelText);
      assert.ok(result);
      const frames = JSON.parse(result[1]).stickerAnimation;
      assert.equal(frames.format, 'apng');
      assert.deepEqual(frames.frames.map(frame => frame.atMilliseconds), [0, 160, 430]);
      assert.equal(visual.length, 3);
      assert.equal(new Set(visual.map(part => part.inlineData.data)).size, 3);
      console.log('Official Gemini CLI received three distinct APNG JPEGs and exact frame timestamps in model-ready parts.');
    }
  }
  const pagedDocuments = [['txt', /FIR GLASS 509267 🧪$/]];
  if (process.platform === 'linux') pagedDocuments.push(['docx', /MAPLE FEN 784931$/], ['xlsx', /STONE WAVE 846529$/]);
  if (process.platform === 'linux' && existsSync(new URL('../runtime/legacy-office/xlrd/__init__.py', import.meta.url))) {
    pagedDocuments.push(['doc', /COPPER HARBOR 728615\n$/], ['xls', /TIDAL DOT 994373$/]);
  }
  for (const [kind, expected] of pagedDocuments) {
    let documentCursor;
    let endOffset = 0;
    let text = '';
    let segments = 0;
    do {
      const parts = await readSample({ kind, output: 'text', longDocument: true, documentCursor });
      const result = parts.find(part => part.text?.includes('textPage'))?.text;
      const context = /^<untrusted_context(?: source="[\w-]+")?>\n([\s\S]+)\n<\/untrusted_context>$/.exec(result ?? '');
      assert.ok(context, `Gemini CLI did not supply the ${kind} segment as untrusted text`);
      const { analysis } = JSON.parse(context[1]);
      assert.equal(analysis.state, 'ready');
      assert.equal(analysis.textPage.startOffset, endOffset);
      endOffset = analysis.textPage.endOffset;
      documentCursor = analysis.textPage.nextCursor;
      text += analysis.text;
      segments++;
    } while (documentCursor && segments < 7);
    assert.equal(documentCursor, null);
    assert.ok(segments > 1);
    assert.match(text, expected);
    console.log(`Gemini CLI resumed the ${kind} fixture to the end through model-ready text parts.`);
  }
  for (const [kind, mimeType, filename] of [['image', 'image/png', 'wechat-media-sample.png'],
    ['audio', 'audio/wav', 'wechat-media-sample.wav'], ['m4a', 'audio/mp4', 'wechat-media-sample.m4a'],
    ['flac', 'audio/flac', 'wechat-media-sample.flac'], ['pdf', 'application/pdf', 'wechat-media-sample.pdf']]) {
    const parts = await readSample({ kind });
    const file = await readFile(new URL(filename, import.meta.url));
    assert.ok(parts.some(part => part.inlineData?.mimeType === mimeType && Buffer.from(part.inlineData.data, 'base64').equals(file)),
      `Gemini CLI did not preserve ${kind} bytes in its model-ready parts`);
  }
  if (renderPdfPages) {
    const pages = await readSample({ kind: 'pdf', pdfPage: 2, pdfPageCount: 2 });
    const rendered = pages.filter(part => part.inlineData?.mimeType === 'image/jpeg');
    assert.equal(rendered.length, 2, 'Gemini CLI did not receive both PDF pages');
    assert.ok(rendered[0].inlineData.data !== rendered[1].inlineData.data, 'Gemini CLI received duplicate PDF pages');
  }

  await client.disconnect();
  now += (tokens.expires_in + 1) * 1000;
  assert.equal((await fetch(endpoint, { method: 'HEAD', headers })).status, 401, 'The expired access token remained valid');
  await storage.saveToken(name, { ...initialToken, expiresAt: Date.now() - 1 }, registered.client_id, discovered.tokenUrl, endpoint);
  await client.connect();
  assert.ok((await client.discoverTools(context)).some(tool => tool.serverToolName === media.serverToolName),
    'Gemini CLI did not rediscover the media tool after token expiry');
  const renewed = (await storage.getCredentials(name))?.token;
  assert.ok(renewed?.accessToken && renewed.accessToken !== tokens.access_token && renewed.refreshToken &&
    renewed.refreshToken !== tokens.refresh_token, 'Gemini CLI did not save the rotated tokens');
  console.log('Gemini CLI passed OAuth discovery, dynamic registration, synthetic TOTP, S256 exchange, issuer callback, audience isolation, tools/list and refresh token rotation.');
  console.log('Its MCP client preserved partial coverage and the two-page synthetic unread count.');
  console.log('Its MCP client delivered the synthetic Channels card and byte-exact PNG/WAV/M4A/FLAC/PDF parts to the model input adapter.');
  if (renderPdfPages) console.log('Its MCP client also delivered two distinct rendered PDF pages as JPEG parts.');
} finally {
  try {
    await client?.disconnect();
  } finally {
    server.closeAllConnections();
    await new Promise(resolve => server.close(resolve));
    hub?.close();
    await rm(root, { recursive: true, force: true });
  }
}
