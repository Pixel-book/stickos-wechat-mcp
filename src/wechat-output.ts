import { z } from 'zod';
import { nativeLoginProgressStates } from './wechat-api.js';
import { historyCoverageSchema } from './wechat-history-coverage.js';
import { forwardedAttachmentHints, forwardedEntryKinds, forwardedLimits, forwardedReasons, forwardedStates } from './wechat-forwarded.js';
import { audioContentMimes, officeImagePageLimit, officeImagesPerPage, speechLanguages, speechStartLimit,
  stickerAnimationFormats, stickerFramesPerRead } from './wechat-media-analysis.js';
import { officeMimeTypes, stickerPreviewMimes } from './wechat-media.js';
import { messageKinds } from './wechat-message-kind.js';
import { maxPdfPagesPerRead } from './wechat-pdf.js';

const text = z.string();
export const mediaSampleKinds = ['image', 'sticker', 'sticker-webp', 'sticker-apng', 'audio', 'm4a', 'flac', 'doc', 'xls', 'docx', 'xlsx', 'txt', 'video', 'pdf',
  'forwarded', 'channels', 'special-messages'] as const;
export const mediaDownloadAvailability = ['requestable', 'owner_approval_required', 'unauthorized', 'size_unverified', 'size_limit', 'unsupported'] as const;
export const chatAttachmentMimes = ['application/pdf', 'image/png', 'image/jpeg', ...stickerPreviewMimes, officeMimeTypes.docx, officeMimeTypes.xlsx, ...audioContentMimes, 'video/mp4'] as const;
export const chatDraftFileLimit = 4;
export const chatDraftTranscriptLimit = 2;
export const maxBatchTranscripts = 6;
const draftFileCount = z.number().int().min(2).max(chatDraftFileLimit);
const chatContext = { delivery: z.literal('model_context').optional(), includesImages: z.literal(true).optional(),
  transcriptCount: z.number().int().min(1).max(chatDraftTranscriptLimit).optional(), videoPreview: z.literal(true).optional(),
  pdfPagePreview: z.literal(true).optional(), stickerPreviewCount: z.number().int().min(1).max(2).optional(),
  pendingStickerCount: z.number().int().min(1).max(2).optional(),
  nativePreviewCount: z.number().int().min(1).max(chatDraftFileLimit).optional() };
const chatDownloadCount = z.number().int().min(1).max(chatDraftFileLimit);
const chatAttachment = z.object({ state: z.enum(['awaiting_approval', 'ready']), mimeType: z.enum([...chatAttachmentMimes, 'image/*']),
  expiresAt: text.optional(), ownerConfirmationRequired: z.literal(true).optional(), downloadCount: chatDownloadCount.optional(), ...chatContext });
const count = z.number().int().nonnegative();
const cursor = text.nullable();
const maybeText = text.nullish();
const directoryItem = z.looseObject({ id: text, displayName: maybeText });
const chat = directoryItem.extend({ kind: text.optional(), unreadCount: count.nullish(),
  lastMessage: z.looseObject({ id: text, createdAt: maybeText, text: text.optional() }).nullish() });
const mediaReference = z.object({ chatId: text, messageId: text });
const forwardedMediaFields = { embeddedMediaAvailable: z.literal(false).optional(),
  embeddedMediaReason: z.literal('native_summary_no_asset_id').optional() };
const forwardedSummary = z.object({ state: z.enum(forwardedStates), title: text.optional(), embeddedMediaAvailable: z.literal(false),
  truncated: z.boolean(), limits: z.array(z.enum(forwardedLimits)) });
const forwardedEntry = z.looseObject({ text, senderLabel: text.optional(), kind: z.enum(forwardedEntryKinds), title: text.optional(),
  reason: z.enum(forwardedReasons).optional(), attachment: z.object({ kindHint: z.enum(forwardedAttachmentHints),
    availability: z.literal('unavailable'), reason: z.literal('native_summary_no_asset_id') }).optional() });
const forwardedPreview = forwardedSummary.extend({ entries: z.array(forwardedEntry.extend({ entries: z.array(forwardedEntry).optional() })) });
const location = z.object({ latitude: z.number().min(-90).max(90), longitude: z.number().min(-180).max(180),
  name: text.nullable(), address: text.nullable(), scale: z.number().int().nullable(), mapType: text.nullable(), poiId: text.nullable(),
  coordinateSystem: z.literal('unknown') });
const nativeNotice = z.discriminatedUnion('kind', [
  z.object({ kind: z.literal('group_announcement'), text: text.optional() }),
  z.object({ kind: z.literal('file_upload'), filename: text.optional(), transferStatus: z.literal('unconfirmed') }),
  z.object({ kind: z.literal('location_sharing'), title: text.optional(), liveLocationAvailable: z.literal(false) }),
]);
const messageContent = z.looseObject({ kind: z.enum(messageKinds), untrusted: z.literal(true),
  media: mediaReference.extend({ assetIds: z.array(text).max(40).optional() }).optional(),
  status: z.enum(['ready', 'media_required', 'partial', 'unsupported']).optional(), reason: text.optional(),
  native: z.object({ type: z.number().int().nullable(), subtype: z.number().int().nullable() }).optional(),
  sticker: z.object({ source: z.enum(['sticker_message', 'shared_sticker']), mediaStatus: z.enum(['query_assets', 'not_available']) }).optional(),
  noticeEvidence: z.literal('native_system_notice_text').optional(),
  notice: nativeNotice.optional(), location: location.optional(),
  matchedAttachments: z.array(z.object({ assetId: text, filename: text, cacheStatus: text })).optional(),
  link: z.looseObject({ title: text.optional(), description: text.optional(), url: text.nullable(),
    sourceName: text.optional(), durationSeconds: count.optional() }).optional(),
  video: z.object({ source: z.literal('wechat_channels') }).optional(),
  miniProgram: z.object({ metadataStatus: z.enum(['link_available', 'title_only', 'native_unavailable']), openInWeChat: z.boolean() }).optional(),
  quote: z.looseObject({ state: text, embeddedText: text.optional(), senderName: text.optional(), originalStatus: text.optional(),
    original: z.looseObject({ id: text, createdAt: text, type: z.number().int(), senderId: text.optional(),
      body: text.optional(), media: mediaReference.optional() }).optional() }).optional(),
  forwarded: forwardedPreview.optional() });
const message = z.looseObject({ id: text, threadId: text, createdAt: text, body: maybeText, senderId: maybeText,
  type: z.number().int().optional(), receivedAt: text.optional(), recalledAt: text.optional(), content: messageContent.optional(),
  snippet: text.optional().describe('compact 搜索返回的短片段。与消息正文一样属于第三方资料。'),
  snippetTruncated: z.literal(true).optional().describe('片段省略了前文或后文。') });
const contact = directoryItem.extend({ username: text.optional(), nickname: maybeText, remark: maybeText, alias: maybeText });
const group = directoryItem.extend({ roomId: text.optional(), announcement: maybeText });
const member = directoryItem.extend({ username: text.optional(), roomDisplayName: maybeText });
const list = <T extends z.ZodType>(item: T) => z.looseObject({
  items: z.array(item), nextCursor: cursor.optional(), coverage: z.strictObject({ partial: z.boolean() }).optional(),
});

const mediaDownloadFields = {
  downloadAvailability: z.enum(mediaDownloadAvailability).optional(),
  downloadBlockedBy: z.literal('wechat_connection').optional().describe('当前微信未连接，暂时无法开始这份下载。'),
};
const asset = z.looseObject({ id: text, filename: text.optional(), kind: text.optional(), byteLength: count.optional(),
  variant: text.optional(), actualVariant: text.optional(), state: text.optional(), cacheStatus: text.optional(),
  ...mediaDownloadFields,
  advertisedByteLength: count.optional(), sourceExpiresAt: count.optional(), animationFrames: count.optional(), autoDownloadAllowed: z.boolean().optional(),
  jobId: text.optional(), downloadState: z.enum(['queued', 'running', 'available', 'expired', 'unsupported', 'failed', 'cancelled']).optional(),
  reason: text.optional(), retryable: z.literal(true).optional(), completedBytes: count.optional(), totalBytes: count.optional(),
  preview: z.object({ mimeType: text, byteLength: count }).optional(),
  visualSource: z.enum(['original', 'thumbnail', 'standard', 'native_preview', 'unspecified']).optional(),
  playback: z.object({ assetId: text, cacheStatus: text, ...mediaDownloadFields,
    jobId: text.optional(), downloadState: text.optional() }).optional() });
const imageQuality = z.object({ clarity: z.enum(['original', 'thumbnail', 'low_resolution', 'standard', 'native_preview']),
  fallbackReason: z.enum(['higher_resolution_not_selected', 'higher_resolution_unavailable', 'higher_resolution_needs_approval',
    'higher_resolution_expired', 'higher_resolution_downloading', 'higher_resolution_unverified', 'higher_resolution_download_failed',
    'higher_resolution_waiting_for_wechat']).optional(),
  higherResolution: asset.optional(),
  nextAction: z.enum(['read_cached', 'show_approval_card', 'open_approval_page', 'request_download', 'check_download', 'open_in_wechat',
    'wait_for_wechat']).optional() });
const extraction = z.object({ state: text, text: text.optional(), method: text.optional(), truncated: z.boolean().optional() });
const speechAnalysis = extraction.extend({ segment: z.object({ startSeconds: count, durationSeconds: z.number().nonnegative(),
  nextStartSeconds: count.nullable() }).optional(),
  review: z.object({ reason: z.literal('short_repeated_fragment'), original: z.object({ method: z.literal('sensevoice'), text }),
    secondPass: z.enum(['different', 'same', 'no_text', 'unavailable']),
    alternative: z.object({ method: z.literal('whisper'), text }).optional() }).optional() });
const pdfPage = z.object({ number: z.number().int().positive(), nextPage: z.number().int().positive().nullable() });
const officePageNumber = z.number().int().min(1).max(officeImagePageLimit);
const officeImages = z.object({
  page: officePageNumber,
  state: z.enum(['ready', 'none', 'out_of_range', 'unsafe_or_invalid', 'batch_limit']),
  nextPage: officePageNumber.nullable(),
  sourceLimited: z.literal(true).optional(),
  items: z.array(extraction.extend({ index: count, paragraph: count.optional(), sheet: text.optional(), cell: text.optional(),
    width: count.optional(), height: count.optional(), mimeType: z.literal('image/jpeg').optional(),
    ocr: extraction.optional(),
    reason: z.enum(['cropped', 'embedded_image_missing', 'image_format']).optional() })).max(officeImagesPerPage),
});
const mediaAnalysis = z.looseObject({ ...speechAnalysis.shape,
  durationSeconds: z.number().positive().optional(), pageLimit: count.optional(),
  textPage: z.object({ startOffset: count, endOffset: count, nextCursor: text.nullable(), sourceTextLimited: z.literal(true).optional() }).optional(),
  officeImages: officeImages.optional(),
  videoSegment: z.object({ startSeconds: count, endSeconds: z.number().positive(), nextStartSeconds: count.nullable() }).optional(),
  subtitles: extraction.extend({ cues: z.array(z.object({ startSeconds: z.number().nonnegative(),
    endSeconds: z.number().positive(), text })).max(64).optional() }).optional(),
  hasAudio: z.boolean().optional(), audioTranscript: speechAnalysis.optional(),
  frameOcr: z.array(extraction.extend({ atSeconds: z.number().nonnegative() })).max(2).optional(),
  pdfOcr: z.object({ pages: z.array(z.object({ page: count, state: text })), unattempted: count }).optional(),
  pageRenderState: text.optional() });
const pdfPages = z.array(z.object({ number: z.number().int().positive(), analysis: mediaAnalysis,
  contentIndex: z.number().int().positive().optional() })).min(1).max(maxPdfPagesPerRead);
const stickerAnimation = z.object({ state: text, format: z.enum(stickerAnimationFormats).optional(), frameCount: count.optional(), durationMilliseconds: count.optional(),
  frames: z.array(z.object({ frameNumber: z.number().int().positive(), atMilliseconds: count, durationMilliseconds: count,
    contentIndex: z.number().int().positive().optional(), ocr: extraction.optional() })).max(stickerFramesPerRead).optional() });
const contentBlocks = z.array(z.object({ contentIndex: z.number().int().positive(), type: z.enum(['image', 'audio', 'resource']),
  mimeType: text.optional() })).optional().describe('网关发出的内容块。按索引核对宿主实际收到的类型。');
const media = asset.partial().extend({ messageId: text.optional(), assets: z.array(asset).optional(), mimeType: text.optional(),
  base64: text.optional(), untrusted: z.literal(true).optional(), width: count.optional(), height: count.optional(),
  imageQuality: imageQuality.optional(), recovery: text.optional(), nativeReason: text.optional(),
  contentBlocks, chatImageApproval: z.object({ tool: z.literal('wechat_prepare_chat_attachment'),
    arguments: mediaReference.extend({ assetId: text, allowThumbnail: z.literal(true).optional() }),
    ownerConfirmationRequired: z.literal(true),
  }).optional().describe('宿主看不到当前缓存图像时，可用这些参数打开本人审批的 ChatGPT 附件卡。'),
  representation: z.literal('preview').optional(), sourceMimeType: text.optional(), sourceByteLength: count.optional(),
  analysis: mediaAnalysis.optional(), pageCount: count.optional(), pdfPage: pdfPage.optional(), pdfPages: pdfPages.optional(),
  frameTimes: z.array(z.number().nonnegative()).optional(), transcription: text.optional(), contentStatus: text.optional(),
  stickerAnimation: stickerAnimation.optional(),
  downloadUrl: text.optional(), expiresAt: text.optional(), ownerConfirmationRequired: z.boolean().optional(),
  ...forwardedMediaFields });
const mediaBatchItem = mediaReference.extend({
  assets: z.array(asset).optional(), selected: media.optional(), contentIndexes: z.array(count).optional(), contentBlocks,
  contentLimited: z.boolean().optional(), error: text.optional(), message: text.optional(), cacheStatus: text.optional(),
  recovery: text.optional(), nativeReason: text.optional(), ...forwardedMediaFields,
});
const transcriptFollowUp = z.object({ tool: z.literal('wechat_get_media_batch'), arguments: z.object({
  messages: z.array(mediaReference.extend({ assetId: text, speechStartSeconds: count.max(speechStartLimit).optional() })).min(1).max(maxBatchTranscripts),
  output: z.literal('text'), includeContent: z.literal(true), transcribe: z.literal(true), extractText: z.literal(false),
  speechLanguage: z.enum(speechLanguages), maxTranscripts: z.number().int().min(1).max(maxBatchTranscripts),
}) });
const unread = z.looseObject({ chatId: text, displayName: maybeText, kind: text.optional(), unreadCount: count.nullable() });
const sendProgress = { phase: text.optional(), nativeReason: text.optional(), completedBytes: count.optional(), totalBytes: count.optional() };
const sendStatus = z.looseObject({
  state: text, idempotencyKey: text, approvalId: text.optional(), expiresAt: text.optional(), sendId: text.optional(),
  chatId: text.optional().describe('发起发送请求时回显工具入参中的会话 ID。'),
  authorizationMode: z.enum(['approval', 'direct']).optional(), nativeState: text.optional(),
  deliveryStatus: z.enum(['not_submitted', 'submitting', 'native_pending', 'accepted', 'sent', 'not_sent', 'unknown']).optional(),
  ownerConfirmationRequired: z.boolean().optional().describe('本条是否仍需本人确认。'),
  confirmationSurface: z.enum(['chat_card', 'client_reply', 'mcp_input', 'management']).optional().describe('chat_card 使用聊天卡片，client_reply 和 mcp_input 由已授权的客户端接收本人对当前草稿的文字确认。'),
  sent: z.boolean().nullable().optional().describe('true 表示微信确认已发送，false 表示未发送，null 表示尚未确认。'),
  replayed: z.literal(true).optional().describe('复用原幂等键查到了已有回执，本次没有再次提交。'),
  retryAt: text.optional().describe('频控拒发时返回当前窗口的最早重试时间，使用 ISO 8601。届时可用新的幂等键发起发送。'),
  failureCode: text.optional(), message: text.optional().describe('可直接向用户展示或读出的发送进度或失败原因。'),
  managementUrl: text.optional(), uploadUrl: text.optional(), receiptUrl: text.optional(), maxUploadBytes: z.record(text, count).optional(),
  ...sendProgress,
  result: z.looseObject({ content: z.array(z.looseObject({ type: text })).optional(), state: text.optional(), isError: z.boolean().optional(),
    structuredContent: z.looseObject({ state: text.optional(), error: text.optional(), message: text.optional(), ...sendProgress }).optional() }).optional(),
});

const resultShapes = {
  chats: list(chat),
  messages: list(message).extend({ scope: z.enum(['local_wechat_history', 'retained_wechat_archive', 'recalled_wechat_copy']).optional(),
    historyCoverage: historyCoverageSchema.optional(),
    coverage: z.strictObject({ partial: z.boolean(), missingSubtype: count.optional() }).optional(),
    kinds: z.array(z.enum(messageKinds)).optional(), compact: z.literal(true).optional(),
    returned: count.optional(), day: z.object({ date: z.iso.date(), timeZone: text }).optional(),
    pageOrder: z.literal('oldest_first').optional(), nextCursorDirection: z.literal('earlier_page').optional(),
    mediaContext: z.object({ items: z.array(mediaBatchItem), candidates: count, withContent: count,
      withText: count.describe('有本机提取文字、转录、字幕或 OCR 的消息数。'),
      withMediaBlocks: count.describe('服务端发出 MCP 图像、音频或资源块的消息数。用 contentBlocks 核对客户端实际收到的类型。'),
      unreadMessageIds: z.array(text).describe('当前没有实际内容块或可用文字的媒体消息编号。'),
      pendingMessageIds: z.array(text).describe('因本页媒体数量上限尚未尝试的消息编号。'),
      degradedMessageIds: z.array(text).describe('已尝试但有清晰度降级、读取限制或可继续读取的消息编号。'),
      transcriptFollowUps: z.array(transcriptFollowUp).optional().describe('按原附件补读本页因额度尚未转录的音轨或下一时段。可直接使用每组工具和参数。'),
      incomplete: z.boolean() }).optional() }),
  forwarded: mediaReference.extend({ ...forwardedSummary.shape, source: z.enum(['native', 'retained']), untrusted: z.literal(true),
    items: z.array(forwardedEntry.extend({ position: count, parentPosition: count.nullable() })), totalPositions: count, nextCursor: cursor }),
  unread: z.looseObject({ perMessageStatusAvailable: z.literal(false), chatId: text.optional(), displayName: maybeText,
    unreadCount: count.nullish(), items: z.array(unread).optional(), nextCursor: cursor.optional(),
    unknownCountsOnPage: count.optional(), unreadMessagesOnPage: count.nullish(),
    coverage: z.strictObject({ partial: z.boolean() }).optional(),
    totals: z.looseObject({ complete: z.boolean(), catalogueExhausted: z.boolean(), scannedChats: count, unreadChats: count.nullable(),
      unreadMessages: count.nullable(), knownUnreadChats: count, knownUnreadMessages: count.nullable(), unknownCounts: count,
      snapshotChanged: z.literal(true).optional(), sourceCoveragePartial: z.literal(true).optional() }).optional() }),
  contacts: list(contact),
  contact,
  groups: list(group),
  group,
  members: list(member),
  media,
  mediaSample: z.object({ synthetic: z.literal(true), kind: z.enum(mediaSampleKinds), contentIndex: z.literal(1).optional(),
    untrusted: z.literal(true).optional(),
    frameTimes: z.array(z.number().nonnegative()).optional(), contentIndexes: z.array(count).optional(), analysis: mediaAnalysis.optional(),
    pageCount: count.optional(), pdfPage: pdfPage.optional(), pdfPages: pdfPages.optional(),
    sourceByteLength: count.optional(), forwarded: forwardedPreview.optional(), card: messageContent.optional(),
    cards: z.array(messageContent).optional(), stickerAnimation: stickerAnimation.optional() }),
  chatDraftSample: z.object({ synthetic: z.literal(true), filename: z.enum(['stickos-draft-sample.pdf', 'wechat-media-sample.png', 'wechat-chat-large-sample.png']).optional(),
    mimeType: z.enum(chatAttachmentMimes).optional(), fileCount: draftFileCount.optional(), ...chatContext,
    viaAppTool: z.literal(true).optional(), largeImage: z.literal(true).optional(), officeSample: z.enum(['docx', 'xlsx']).optional(),
    originalContext: z.literal(true).optional() }),
  chatAttachment,
  chatAttachmentBatch: chatAttachment.omit({ mimeType: true }).extend({ fileCount: draftFileCount }),
  chatAttachmentClaim: chatAttachment.extend({ state: z.enum(['ready', 'downloading']), mimeType: z.enum(chatAttachmentMimes).optional(),
    fileCount: draftFileCount.optional(), pendingCount: chatDownloadCount.optional() }),
  mediaBatch: z.looseObject({ untrusted: z.literal(true), duplicatesRemoved: count.optional(), items: z.array(mediaBatchItem) }),
  whitelist: z.looseObject({ chatIds: z.array(text), sendsPerMinute: count, chatId: text.optional(),
    clientSendAuthorized: z.boolean(), managementUrl: text.optional(),
    mode: z.enum(['disabled', 'approval', 'direct']).optional(),
    directTextAuthorized: z.boolean().optional().describe('指定 chatId 时，是否同时满足会话长期授权和当前客户端 OAuth 发送权限。客户端操作确认单独生效。'),
    textSendAvailability: z.enum(['recipient_disabled', 'send_scope_required', 'wechat_unavailable', 'approval_required', 'direct']).optional()
      .describe('指定 chatId 时，结合当前会话授权、OAuth 发送权限和微信连接给出的普通文本发送状态。'),
    recipients: z.array(z.object({ chatId: text, mode: z.enum(['approval', 'direct']), authorizedAt: text.optional() })).optional() }),
  sendStatus,
  sendBatch: z.looseObject({ managementUrl: text, ownerConfirmationRequired: z.literal(true),
    items: z.array(z.looseObject({ chatId: text, approvalId: text, state: text, expiresAt: text.optional() })) }),
  connection: z.looseObject({ accountId: text, label: text, state: text, authenticated: z.boolean(),
    identityVerified: z.boolean(), lastSuccessAt: text.nullable(), nextCheckAt: text.nullable(), listenRules: count,
    invalidRules: count, pendingMessageReads: count, loginAvailable: z.boolean(),
    automaticLoginAttemptUsed: z.boolean().optional().describe('本次掉线已使用一次自动登录机会，后续可由本人手动发起。'),
    login: z.looseObject({ state: text, expiresAt: text, qrAvailable: z.boolean() }).optional(),
    nativeLoginProgress: z.object({ state: z.enum(nativeLoginProgressStates), observedAt: text }).optional(),
    mcpEvents: z.object({ mode: z.enum(['disabled', 'discovery_only', 'configured']),
      ordinaryChatTool: z.literal('wechat_list_events'), active: count,
      lastDelivery: z.enum(['accepted', 'retrying', 'failed']).optional(), time: text.optional() }).optional(),
    notifications: z.looseObject({ state: text, time: text.optional() }), pdfAttachmentsAvailable: z.boolean() }),
  retention: z.looseObject({ shortTermDays: count, archivePolicy: text, messages: count, retainedMessages: count, events: count,
    lastCleanupAt: text.nullable(), pendingDrafts: count, nativeRetention: text, nativeAutoDownloadMaxBytes: count.nullable(),
    stagingUploads: z.looseObject({ pending: count, overdue: count, unconfirmed: count, lastUnconfirmedAt: text.nullable() }) }),
  events: z.looseObject({ items: z.array(z.looseObject({ cursor: count, kind: text, time: count,
    chatId: text.optional(), messageId: text.optional(), messageKind: z.enum(messageKinds).optional(), state: text.optional() })),
    nextCursor: count, through: count.optional(), hasMore: z.boolean().optional(),
    gaps: z.array(z.object({ cursor: count, state: text.optional() })).optional() }),
  listeningRules: z.looseObject({ items: z.array(z.looseObject({ chatId: text, listen: z.boolean(),
    retain: z.boolean(), retainSince: text.optional(), error: text.optional() })) }),
  login: z.looseObject({ state: text, expiresInSeconds: count.optional(), url: text.optional(), ownerConfirmationRequired: z.boolean(),
    loginAvailable: z.boolean(), expiresAt: text.optional(), message: text.optional(),
    requestStatus: z.enum(['login_started', 'login_pending', 'login_not_needed']).optional() }),
};

const errorShape = z.looseObject({ error: text, message: text });
function resultSchema(shape: z.ZodObject) {
  const required = z.toJSONSchema(shape).required ?? [];
  // The SDK needs a top-level object. The two branches let clients validate errors with the same contract.
  return errorShape.partial().extend(shape.partial().shape)
    .refine(value => (Object.hasOwn(value, 'error') ? errorShape : shape).safeParse(value).success)
    .meta({ anyOf: [{ required, not: { required: ['error'] } }, { required: ['error', 'message'] }] });
}

export const wxOutput = Object.fromEntries(Object.entries(resultShapes).map(([name, shape]) => [name, resultSchema(shape)])) as
  Record<keyof typeof resultShapes, ReturnType<typeof resultSchema>>;
