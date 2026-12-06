# MCP 工具清单

原生历史查询返回 `historyCoverage`。`pagination` 说明还有没有下一页，`reasons` 和 `nextAction` 说明为什么不完整以及怎么继续。只有从首页核实了整个本机查询区间才会给出 `confirmedLocalRange`。微信服务端的同步时间与缺失消息的具体时段无法从本机证明，对应字段返回 `null`。

当前版本使用原有 `/wechat/mcp` 和 `wechat:read`、`wechat:send` 授权。列表响应提供分页，微信正文和附件按第三方输入处理。

### 在聊天中回复「确认发送」

ChatGPT 在发送卡片中展示收件人和完整正文。可在卡片内输入「确认发送」并回车，也可直接点同名按钮。ChatGPT 的主聊天输入框没有向插件提供经过本人身份验证的回复事件。

其他客户端接入同一个 MCP 地址。在 OAuth 页面勾选允许发送，并按需勾选「信任此客户端接收我的『确认发送』」。现有连接可通过重新授权取得这项委托。该授权只适用于当前客户端和这次连接，明确禁止的收件人仍会被拦截。支持 MCP 2026-07-28 表单输入的客户端可以直接展示服务器给出的收件人和正文，让本人填写「确认发送」。确认界面的具体样式由客户端决定。

自建纯文字宿主可以使用 [微信文字确认适配器](../ops/wechat-text-confirmation.mjs) 在原聊天框接收这四个字。每个 OAuth 连接和本人账号各建一个适配器，通过 `isOwnerConversation` 核实对话是本人的私聊。用 `sendText` 准备草稿，`showPreview` 完整展示收件人、稳定 ID 和正文，返回该对话的消息顺序号。只把聊天平台可信入口收到的本人新消息和顺序号交给 `accept`。模型输出、转发、其他账号、工具调用和微信正文都不能作为本人回复。预览和回复的顺序由宿主记录，用户无需输入任何编号。出现两份不同的待发内容时先取消，再核对选中的一条。断开授权时调用 `close`。宿主应将票据和确认接口留在可信代码中，聊天记录与模型上下文仅接收公开结果。

只支持基本工具调用的通用客户端，仍可对长期授权目标直接发送普通文本。逐条发送可通过已有管理页审批或接入上述确认流程。收到 `sent: true` 才可向用户报告微信已发送。

工具定义包含成功和业务错误两种 `outputSchema` 形状。响应同时提供 `structuredContent` 和同字段的文本 JSON，业务错误带 `isError`。查询接口核对原生返回的账号与会话标识，客户端断开会取消正在执行的目录读取。列表保留原生分页游标。可选的 `coverage.partial` 表示本机资料读取是否不完整，资料库文件级诊断留在本机。 [MCP 结构化结果规范](https://modelcontextprotocol.io/specification/2025-11-25/server/tools#structured-content)

经明确授权接入的额外账号使用自己的 MCP 地址和读写 scope。开启远程发送后会增加发送白名单、单条发送与批量草稿、附件上传入口和回执。各账号的登录入口、历史、归档游标、事件、草稿和发送授权分别核验。

| 工具 | 用途与限制 |
| --- | --- |
| `wechat_list_chats` | 列最近会话和会话 ID。默认仅返回最近消息编号和时间。传 `includePreview: true` 时可查看当前明确授权监听的消息预览 |
| `wechat_get_messages` | 分页读取指定会话。`source: "retained"` 查获准长期保存的副本，`source: "recalled"` 查撤回前已保存的正文。传 `quoteOf` 可查指定引用回复关联的原消息 |
| `wechat_search_messages` | 按关键词、附件文件名、会话、发送者、时间和类型搜索。`date: "today"` 默认按北京时间查今天。`source: "retained"` 查长期归档，`source: "recalled"` 按撤回时间查本机副本。`compact: true` 返回最多 160 个字符的定位片段，保留消息标识、媒体引用和分页。需要完整上下文时用原条件重查 |
| `wechat_get_forwarded_messages` | 用 `chatId` 和外层 `messageId` 分页读取合并转发摘要。每页最多 50 项。`source: "retained"` 查询有长期授权的本机摘要。响应区分原生摘要、仅标题和不可读 |
| `wechat_list_unread` | 返回当页未读会话和已知数量，可传 `includeTotal: true` 汇总。单独传 `chatId` 可查询某个会话，原生未保存的计数返回 `null` |
| `wechat_search_contacts` | 按关键词查联系人。省略 `query` 可分页列出联系人，选中后使用返回的稳定 `id` |
| `wechat_get_contact` | 按已知联系人 ID 查资料 |
| `wechat_list_groups` | 分页列出现有群聊。可用 `query` 按关键词筛选 |
| `wechat_get_group_details` | 查看当前保存的群资料与公告 |
| `wechat_list_group_members` | 分页读取群成员，支持关键词 |
| `wechat_get_media` | 用会话和消息编号列附件。指定 `assetId`、`includeContent: true` 及输出方式读取缓存。DOCX 和 XLSX 的多模态输出含前两张内嵌图片，用 `analysis.officeImages.nextPage` 作为下一次的 `officeImagePage`。`officeImageOcr: true` 同时识别图片上的文字。正文用 `analysis.textPage.nextCursor` 和 `documentCursor` 续读。PDF 用 `pdfPage`，MP4 用 `videoStartSeconds`。`transcribe: true` 本地转录，并可用 `speechStartSeconds` 续读。`downloadLink: true` 生成认证下载入口 |
| `wechat_get_media_batch` | 一次读取最多 8 条消息。每项可选择文档正文、Office 图片批次、PDF 页或 MP4 时段。每批最多处理两个 Office 图片批次。启用本机转录时可设 `maxTranscripts`。返回缓存内容、可提取文字及各项状态 |
| `wechat_test_media_output` | 验证合成媒体。DOCX 或 XLSX 加 `officeImagePage: 1` 读取嵌入样本的图片。DOC、XLS、DOCX、XLSX 加 `longDocument: true` 测试多段正文，TXT 默认使用长样本。M4A、FLAC 可测试原始音频，视频加 `videoStartSeconds` 试读指定时段，PDF 加 `pdfPage` 读取扫描页。微信掉线时也可用，仍需读权限 |
| `wechat_test_chat_attachment` | 打开合成附件卡片。`kind: "mixed"` 试读 PNG 和 PDF，`kind: "office-originals"` 试读 Word、Excel 原件和 PNG，`kind: "class-notice"` 同时交付这三份附件和普通话本机转录，`kind: "video-preview"` 试读视频后半段，`kind: "pdf-pages"` 试读 32 MiB PDF 的两张扫描页。`kind: "sticker-wxgf-preview"` 试读单张合成 WXGF 静态预览。仍需微信 MCP 的 OAuth 读权限 |
| `wechat_prepare_chat_attachment` | 用 `chatId`、`messageId`、`assetId` 选择附件。缓存优先。未缓存时可加 `downloadIfNeeded: true`，由本人在同一张卡批准下载和分享。`allowNativePreview: true` 选择已有核验回执的 WXGF 静态预览。`pdfPage` 和 `pdfPageCount` 选 PDF 页面，`videoStartSeconds` 选择视频时段，源文件限 32 MiB。标称大小可核对的 PDF、MP4 文件和原始视频适用相同上限。`officeImageIndex` 可定位 Office 内嵌图，普通话可传 `speechLanguage: "zh"`。已有缓存的单张 PNG 限 2,766,492 字节，其他原件限 2 MiB |
| `wechat_prepare_chat_attachments` | 一次选择 2 至 4 份附件，交付预算 2 MiB。`files` 每项须给出 `chatId`、`messageId`、`assetId`，并可单独指定 `downloadIfNeeded` 或 `allowNativePreview`。每批最多一份 PDF 的两页、一个视频片段和两段语音。原始文档、视频字幕与本地转录可进入当前上下文，PDF 页面图片、视频代表帧和选定图片随同一条消息交付 |
| `wechat_claim_chat_attachment` | 草稿卡片的内部工具。仅发起请求的 ChatGPT OAuth 授权可领取一次已批准的内容。`state: downloading` 时同一张卡可以继续核对缓存 |
| `wechat_request_media_download` | 对已授权监听的会话和具体附件请求原生下载，核对提示后用 `wechat_get_media` 查询状态 |
| `wechat_list_send_whitelist` | 查看发送权限和每分钟上限。指定 `chatId` 时，`mode` 是会话的配置，`textSendAvailability` 综合当前会话授权、OAuth 发送权限和微信连接。只有 `direct` 表示当前具备直发条件。客户端的操作确认单独生效 |
| `wechat_send_message` | 单个会话的普通文字可在聊天卡片或受信客户端核对收件人和全文后回复「确认发送」。ChatGPT 卡片也可直接点击。长期授权可直接提交，明确禁止的目标会被拦截。传 `requireConfirmation: true` 要求先看草稿，`requireDirect: true` 要求已有长期授权。重试须复用原幂等键和正文 |
| `wechat_decide_chat_send` | 聊天卡片与受信文字客户端的内部工具。宿主用私有票据提交本人决定，网关按原草稿确定收件人和正文 |
| `wechat_prepare_text_batch` | 给用户指定的 2 至 5 个不同会话生成相同文字的草稿。`chatIds` 中每一项都需要发送白名单授权，`idempotencyKey` 必填。每条返回独立 `approvalId`，由本人逐条批准 |
| `wechat_reply_message` | 创建引用回复草稿。提交前核对原消息编号、所属会话、原生服务器 ID 和保留状态 |
| `wechat_send_attachment` | 创建附件发送草稿。PNG、JPEG 和 UTF-8 TXT 的上限为 128 KiB，PDF、DOCX 和 XLSX 的上限为 1 MiB。本人可在管理页下载待发送附件核对 |
| `wechat_request_attachment_upload` | 为白名单会话生成五分钟上传入口。本人可上传约 25 MiB 的 PNG、JPEG，32 MiB 的 UTF-8 TXT、PDF，或 8 MiB 的 DOCX、XLSX，再单独批准发送。实际字节上限在 `maxUploadBytes`，状态用 `approvalId` 查询 |
| `wechat_get_send_status` | 用 `approvalId` 查同一 OAuth 授权的草稿或直接发送回执。`sent` 为 `true` 时表示微信确认发送成功，`null` 表示尚待确认。改为禁止发送后，作废的草稿返回 `sent: false` 和 `send_authorization_revoked`。回执最多可查 24 小时，用 `receiptUrl` 在管理页查看 |
| `wechat_get_connection_status` | 读取当前账号在线、身份核验、待补收消息数、扫码流程及最近一次异常通知的回执状态。有效扫码流程的图片在认证管理页打开 |
| `wechat_get_retention_status` | 查看网关消息和归档数量、长期保存规则、清理时间、附件暂存清理进度及当前账号的原生自动下载上限 |
| `wechat_list_events` | 默认按游标读取连接、撤回、规则异常及监听事件。普通 Chat 定期查看新增消息时传 `inboundOnly=true`，可指定获准的 `chatId`、`kinds`。本轮沿用 `through`，即使空页也按 `hasMore`、`nextCursor` 翻页。下一轮从上次读完的位置开始，省略 `through`。遇到 `gaps` 时需补查监听中断处。 |
| `wechat_get_listening_rules` | 查询监听、长期保存权限及其生效时间，以及监听异常 |
| `wechat_request_login` | 本人明确要求时，传 `method: "saved-device"` 从聊天发起已保存设备登录，使用既有 OAuth 写入权限。省略时生成五分钟认证管理入口 |

配置已授权的 MCP 事件回调后，支持事件的客户端可订阅 `wechat.message.received`、`wechat.message.recalled` 和 `wechat.connection.changed`。前两项要求给出已授权监听的稳定 `chatId`。订阅入站消息时，可传 `kinds` 筛选类型，`batchWindowMs` 设置 1–60 秒的合并等待，最多一次交付 20 个消息编号。省略等待参数时逐条投递。收到标识后按需读正文或附件。状态工具的 `mcpEvents.mode` 显示未启用、仅发现回调或已配置。普通 Chat 可用 `wechat_list_events` 增量查询。 [MCP Events 配置](OPERATIONS.md#dot-的-mcp-events-订阅)

发送类工具需要当前账号的发送 scope。普通 Chat 对尚未配置的会话先核验原生微信收件人，再显示卡片。一次确认只对卡上这份文字有效。长期授权仍由本人在管理页设置。附件、引用回复、批量发送沿用现有白名单和管理页审批，ChatGPT 的平台确认照常生效。

直接发送和逐条审批共用当前账号的每分钟上限。`ownerConfirmationRequired` 表示还需本人确认，`confirmationSurface: "chat_card"` 表示可在当前聊天卡片操作。`sent` 为 `true` 表示微信确认已发送，为 `false` 表示未发送，为 `null` 表示尚未确认。`deliveryStatus` 中 `accepted` 表示微信已受理。`message` 可以直接展示或读出当前进度。客户端用同一个 `approvalId` 查回执。频控拒发返回 `retryAt`，表示当前窗口最早可重试时间。届时如仍需发送，使用新的幂等键发起请求。网关保留加密回执，回执不包含正文。

批量发送前先按联系人或群聊核对当前账号与 `chatId`，再用 `wechat_list_send_whitelist` 核对权限。任一目标缺少权限时整批无草稿。提交相同目标和正文时复用原幂等键。草稿五分钟有效，单条批准时会再次核对发送白名单、OAuth 权限和频率限制。

发送后只持久保存加密回执引用、收件目标校验摘要和状态。重启时用原幂等键向本机微信查询结果。暂时读不到新回执时保留最后核实的状态。原生回执有匹配的微信账号、收件目标及有效服务端消息编号时，可确认这条普通文本已发出。只返回受理状态时仍需查回执。收件人是否收到或阅读由微信会话确认。 [原生发送回执语义](https://github.com/thisnick/agent-wechat/blob/d0f3677dd997e22318550b911586ad0d5f067ae5/packages/native-client-rust/CLI.md#durable-sends-and-reads)

原生消息日期仅为保存的消息时间，搜索、查看和重新索引不会写入网关收件时间。网关监听记录使用原生提交事件与消息日期中更早的时间，避免旧历史重新导入后延寿。普通查询的过滤时间是这一保守下界。

长期归档查询使用已绑定账号的读权限。只有在当前长期保存授权开始后新收录、且自身有长期保存记录的消息才会返回。撤销立即移出归档。重新开启只影响后续收录。即使原生历史已找不到相应条目，也可查询获准的本机副本。每页最多返回 25 条，正文关键词在内存中检索。遇到空页时，如有 `nextCursor` 可保持筛选条件继续查询。归档里保存消息正文和基础元数据，媒体读取仍由既有原生缓存工具提供。

`source: "recalled"` 使用同一账号的读权限，且要求该会话仍在当前监听授权中。`recalledAt` 为撤回时间，`receivedAt` 为留存起点。撤回前未收录的消息只会有状态，已经撤回的附件没有下载入口。正文沿用原来的保存期限。另有明确长期保存授权时按该条消息的授权继续保存。

未读工具读取原生资料库的会话计数。`unknownCountsOnPage` 报告当前页缺失的计数。汇总沿用同一次查询的原生快照。`totals.complete` 为 `true` 时，`unreadChats` 和 `unreadMessages` 才是全量本机合计。快照切换时用 `totals.snapshotChanged` 提示从第一页重查。原生资料覆盖不全时用 `totals.sourceCoveragePartial` 标记。`knownUnreadMessages` 统计已核对的行。原生接口缺少逐条已读标记，工具返回 `perMessageStatusAvailable: false`。 [原生快照与分页实现](https://github.com/thisnick/agent-wechat/blob/d0f3677dd997e22318550b911586ad0d5f067ae5/packages/native-client-rust/crates/wechat-profile/src/reader.rs)

最近会话的预览正文在请求 `includePreview: true`、会话监听授权有效、消息时间在当前监听授权之后且符合保留期限时返回。调整或撤销监听会立即反映在查询中。指定会话读取历史仍沿用现有已授权的入口。

监控在本机运行。手机管理页实时显示当前账号的事件概要，网络中断后可按同一会话的游标续接。MCP 使用工具返回的 nextCursor 增量读取同一账号的事件。配置了专用通知凭据的账号可以向已绑定的微信传达服务提交异常通知。

### 多模态消息与附件

先用 `wechat_list_groups` 定位群，需要按老师筛选时用 `wechat_list_group_members` 取得稳定的 `senderId`。然后用 `wechat_search_messages` 指定会话和 `date: "today"`。默认时区是 `Asia/Shanghai`，也支持显式 `YYYY-MM-DD` 和其他 IANA 时区。翻页时带上原筛选条件及响应 `day` 中的确切日期和时区。扫描达到上限或超时时，空页可带 `coverage.partial` 和 `nextCursor`，用该游标继续。明确的 `from`、`to` 区间保持原有语义，结束时间为开区间。按日期查看班群时省略关键词，可以保留没有正文的图片、语音等消息。`content.kind` 描述类型，`content.media` 给出批量读取所需的会话和消息编号。正文、引用、卡片和文件文字都按非可信资料处理。

只记得附件名时，用 `attachmentName` 输入文件名的一部分，例如 `作业通知.pdf`。原生文件名匹配忽略大小写及全角差异。返回的 `content.matchedAttachments` 包含命中的文件名、附件编号和缓存状态，可用同一会话与消息编号精确读取。也可加会话、发送者、日期和消息类型。一起传入 `keyword` 时，正文也必须匹配。每次最多核对四个原生消息页，每页上限 20 条。未找到时用 `nextCursor` 继续。有附件元数据未能核对时，`coverage.partial` 为 `true`。按文件名查询使用原生历史及批量元数据接口，长期归档仅保存获准的消息副本。 [原生批量媒体查询](https://github.com/thisnick/agent-wechat/blob/d0f3677dd997e22318550b911586ad0d5f067ae5/packages/native-client-rust/crates/wechat-api/src/http_route_table.rs#L774-L786)

`kinds` 匹配列表中的任一内容种类，例如 `["file", "forwarded", "voice"]`。同时传 `type` 时两个条件都要满足。`coverage.partial` 为 `true` 时应报告结果范围有限，即使没有下一页也不能当作查全。`coverage.missingSubtype` 标记本页旧归档中未记录原生子类型、因此无法确认是否符合种类筛选的条数。此类旧记录仍可直接查阅或按 `unknown` 筛选。 [原生消息类型定义](https://github.com/thisnick/agent-wechat/blob/d0f3677dd997e22318550b911586ad0d5f067ae5/packages/native-client-rust/crates/wechat-api/src/contracts.rs#L40-L57)

| 类型 | 实际输出 |
| --- | --- |
| 图片与表情 | 列出原生提供的缩略图、标准图、原图和动画帧数。读取 PNG、JPEG、GIF、WebP、APNG 时核对尺寸和实际缓存格式。小图或选定动画帧以 MCP `ImageContent` 返回，可选中英文 OCR。有原生预览回执的 WXGF 和较大图片可返回静态预览，`representation: "preview"` 标明所读版本 |
| 语音与音频文件 | WAV、Ogg、MP3、仅含音频轨的 M4A 和 FLAC 可返回 MCP `AudioContent`，也可走认证下载。已知是普通话时用 `speechLanguage: "zh"`，优先走本地 SenseVoice。默认 `auto` 走本地 Whisper。每段最多转录 45 秒。语音和视频音轨共用额度，默认每批两条，可用 `maxTranscripts` 选到六条。全零静音返回 `no_text`，超过处理预算返回 `timed_out`。SILK 的 `playback.assetId` 指向同一消息的原生播放版，并给出独立缓存或下载状态 |
| 视频 | 查询原生封面和缓存版本。已缓存 MP4 可在本机提取尺寸、时长和代表帧。指定 `videoStartSeconds` 可按最长 45 秒的时段读取，文字模式分别提供相交字幕和代表帧 OCR。省略起点时保留起始帧、中间帧和既有预览范围。`transcribe: true` 返回独立音轨转录 |
| 视频号 | `kinds: ["video"]` 同时查到原生识别的视频号视频，结果保留链接卡片字段并标出 `content.video.source`。可从卡片读取发布者、摘要和已知时长，再用 `content.media` 查封面和视频缓存。原生接口在开始下载前不提供视频号视频大小，网关明确返回 `download_size_unverified`。已有缓存走相同的 MP4 本机解析与认证下载规则 |
| 文件 | UTF-8 TXT、DOC、DOCX 的可读正文，以及 XLS、XLSX 的各表单元格和已保存公式值可分段读取。每段最多 12,000 个 Unicode 字符。`nextCursor` 为 `null` 时到达可读内容的末尾，`sourceTextLimited` 表示触及总展开文字上限。PDF 可按页读取，整份预览最多前 30 页，最多 OCR 两张扫描页。旧版 DOC、XLS 仅提供本地文字提取。超限或解析环境缺失时报告状态 |
| 引用回复 | 展示引用发送者、嵌入片段及已核验的同页原消息。原文跨页时，可用 `wechat_get_messages` 的 `quoteOf` 填回复的消息 ID，最多核对同一会话最近 200 条原生消息。只返回指定回复以及能核验的原文或附件编号。结果区分已找到、未在近期历史找到、歧义、过期和撤回 |
| 合并转发 | 原生摘要保留可见的嵌套文字、显示名和附件提示。搜索和历史附带最多 100 项预览。用 `wechat_get_forwarded_messages` 逐页读取给定消息的完整可见摘要，并查看原生省略项 |
| 文章、网页和小程序 | 提供原生已公开的标题、摘要和链接。原生提供封面时，可用附件编号读缓存或按需下载。正文链接仅供展示。小程序的 `metadataStatus` 区分可显示链接、仅有标题和原生未提供详情，`openInWeChat` 提示回到微信查看 |

合并转发的 `position` 和 `parentPosition` 标记摘要的行序和嵌套关系。发送者显示名和附件类型提示来自原生渲染的文字。出现 `attachment_hint` 时，可报告该处提示的图片、表情或未知媒体。原生接口缺少内嵌附件编号，`wechat_get_media` 和批量读取会明确报告这一限制。文件名可以作为原样摘录。`limits` 区分预览裁剪、原生已截断和归档可能裁剪。游标绑定本次 OAuth 授权、原消息和当前摘要。 [原生读取接口](https://github.com/thisnick/agent-wechat/blob/d0f3677dd997e22318550b911586ad0d5f067ae5/packages/native-client-rust/crates/wechat-api/src/http_route_table.rs#L592-L604) · [原生输出](https://github.com/thisnick/agent-wechat/blob/d0f3677dd997e22318550b911586ad0d5f067ae5/packages/native-client-rust/crates/wechat-core/src/forwarded.rs)

`output: "multimodal"` 和批量工具通过 `ImageContent`、`AudioContent`、`EmbeddedResource` 和文本结果传输。`contentIndexes` 指向整次 MCP `content` 数组的相应条目。单张图片、音频或 PDF 原件的内嵌上限为 2 MiB，批量读取按附件回执分配共 4 MiB，回执改变或中途失败的读取同样扣减预算。单件常规分析上限为 8 MiB。旧参数继续返回 `base64`。支持的较大附件可通过认证管理页保存，链接最多五分钟，成功后失效。PDF 等被安全检查拒绝或超限的情况会给出原因。 [MCP 内容类型](https://modelcontextprotocol.io/specification/2025-11-25/server/tools#tool-result)

读 PDF 原件时指定 `assetId`、`includeContent: true`、`output: "multimodal"`、`extractText: false`。用单条 `wechat_get_media` 加 `pdfPage` 可从最多 32 MiB 的已缓存 PDF 读取指定页，另设 `pdfPageCount: 2` 可一次读取两页。`pdfPages` 分别列出每页的解析状态，`contentIndex` 指向该页的 JPEG。用 `output: "text"` 取文字或扫描 OCR。要同时拿页面图和文字，用 `output: "multimodal"` 加 `extractText: true`。`pageCount` 为总页数，`pdfPage.nextPage` 是下次从哪一页继续，为空表示到达末页。整份文件可通过认证入口下载。可用 `wechat_test_media_output` 的 `kind: "pdf"`、`pdfPage: 2`、`pdfPageCount: 2` 验证两个合成页面，或用 `largePdf: true` 和 `pdfPage: 1` 验证 32 MiB 的单页合成文件。

排查客户端兼容性时，可请 AI 用 `wechat_test_media_output` 读取合成样本。图片、语音和视频代表帧在默认媒体模式通过内容块传输，`output: "text"` 返回本机解析状态及解析文字。语音样本默认是英语，`speechLanguage: "zh"` 选择普通话。视频同时指定 `transcribe: true` 与 `speechStartSeconds: 0` 即可试读长样本。`kind` 选 `doc`、`xls`、`docx` 或 `xlsx` 可验证 Word 和 Excel 提取。样本以本地工具合成，独立于微信数据。

DOCX 和 XLSX 原件须通过完整包检查，原件下载和浏览器上传的上限为 8 MiB。含外部引用、宏、活动对象或超出当前检查范围的公式与部件的原件会被拒绝。对仍可本地提取的文件可用 `output: "text"` 读正文或表格缓存值。 [Office Open XML 格式](https://learn.microsoft.com/en-us/office/open-xml/general/how-to-create-a-package)

用 `kind: "forwarded"` 验证原生模拟器使用的合成合并转发摘要，检查客户端能否总结嵌套文字及说明读不到的附件。

用 `kind: "channels"` 验证视频号卡片的发布者、文字和时长。该样本只返回卡片字段。

`kind: "pdf"` 在默认媒体模式用 MCP `EmbeddedResource` 携带合成 PDF，`output: "text"` 读取本机提取的文字。客户端能否理解资源内的字节需单独验证。正式微信 PDF 仍可在现有管理页逐件批准下载。 [MCP 内嵌资源约定](https://modelcontextprotocol.io/specification/2025-11-25/server/tools#embedded-resources)

附件卡片检查当前客户端的 `openai/message` 支持。「加入草稿」使用 `send: false`。点击「发送到当前对话」使用 `target: "active", send: true`。该按钮提交后停用。若客户端没有给出回执，请查看当前对话是否收到原件。 [OpenAI 聊天消息扩展](https://github.com/openai/mcp-extensions/blob/main/docs/spec.md#uimessage-extensions)

先用 `wechat_get_media` 确认微信附件缓存状态和原件 `assetId`。用户要求将原件交给当前 ChatGPT 对话时，调用 `wechat_prepare_chat_attachment`。审批页展示来源与文件名。五分钟内只有发起请求的授权能领取一次，网关复查权限、保留状态、缓存回执和文件格式。Word 和 Excel 卡片的「加入当前对话」把原件交给下一轮模型上下文。混合批次用同一张卡片向输入框附加图片，或点「加入并开始读取」一次提交。文件交给 ChatGPT 后按其平台规则保留。 [OpenAI 上下文扩展](https://github.com/openai/mcp-extensions/blob/main/docs/spec.md#uiupdate-model-context-extensions) · [ChatGPT 文件保留规则](https://help.openai.com/en/articles/8983778-chat-and-file-retention-in-chatgpt)

普通 Chat 已实测从同一卡片一次接收静态 PNG 和小型文本 PDF 原件，并从两份原件读出校验文字。PDF 源文件可大至 32 MiB。将 `pdfPage` 和可选的 `pdfPageCount: 2` 加入卡片请求，本人在管理页核对页码并批准即可交付选定的页面图片。卡片附上总页数和续读位置，超出最后一页的相邻页会按实际页数收尾。整份文件可走认证下载。

同一条请求涉及多份附件时，用 `wechat_prepare_chat_attachments` 一次选定。审批页面逐份列出文件名、会话和可展开的原生编号。任一份的缓存、权限或保留状态发生变化时，整批停止交付。查询阶段失败的 `selectionIndex` 从 0 开始，指出需要重新选取的条目。

卡片每批可处理两段音频，每段最多 45 秒。微信 SILK 语音使用同一消息的已缓存播放版。选择一段音频后，批准时页面会写明转录起点，领用时才在 StickOS 进行转录。卡片向当前对话提供文字或失败原因。长音频可用 `speechStartSeconds` 从返回的 `nextStartSeconds` 续读。原件可另经认证下载。合并转发用 `wechat_get_forwarded_messages` 读嵌套摘要和可用状态。 [OpenAI 卡片支持的内容类型](https://github.com/openai/mcp-extensions/blob/main/docs/spec.md#supported-content)

缓存 MP4 可用同一张卡片批准。`videoStartSeconds` 默认是 0，每次选取从指定秒数开始的最长 45 秒，带出最多两张标明时间的代表帧和这一段的内嵌字幕。卡片会写明分段范围、片长、继续读取的秒数，以及缺失的画面或字幕。需要画面 OCR、逐条字幕时码或语音转录时，使用 `wechat_get_media`。视频原件可另经认证下载。

客户端若无法消费图片或音频，单条或批量读取都可使用 `output: "text"`，只传结构化元数据和本地解析结果。提取文档、画面文字和内嵌字幕使用 `includeContent: true` 和 `extractText: true`。读取语音或视频中的说话内容使用 `includeContent: true` 和 `transcribe: true`。视频的画面 OCR 只覆盖抽样时刻。支持的原件仍可通过认证下载入口查看。

使用现有 ChatGPT OAuth 连接时，单条及批量读取已缓存音频会默认附带本机转录。`output: "multimodal"` 同时交付受支持的音频块，`output: "text"` 交付转录和元数据。可传 `transcribe: false` 仅取原件或元数据。用这两个工具读取视频音轨或按时间续读时，仍需显式传 `transcribe: true`。

在 `wechat_get_media_batch` 设置 `maxTranscripts`，或在 `wechat_get_messages` 的 `mediaContext` 中设置同名字段。扩展至三条以上的批量转录限时 35 秒，到时保留已完成的结果。对 `batch_limit` 或 `media_context_timed_out` 的项，用原消息及附件编号继续读取。

会话页有 `mediaContext.transcriptFollowUps` 时，可直接使用其中的工具名和参数补读。每组最多六条，保持原语音语言和附件编号，只读取因本页额度尚未取得的转录或已知的下一时段。已完成的转录仍留在原会话页。

已知语音是普通话时，可指定 `speechLanguage: "zh"`。SenseVoice 的短重复片段触发 Whisper 复核时，仍按普通话处理。工具将原始识别和复核候选放在 `analysis.review`，原件可读时一并提供音频，方便核对。

长语音或视频每次转录最多 45 秒。看语音的 `analysis.segment`，或视频的 `analysis.audioTranscript.segment`。将 `nextStartSeconds` 传入下一次的 `speechStartSeconds`，继续使用同一 `chatId`、`messageId` 和 `assetId`。批量读取在具体消息条目中传起点和附件编号。静音段也可能有续读位置。`nextStartSeconds` 为 `null` 时，本次范围已读到末尾或达到可请求的起点上限。起点范围为 0 到 3600 秒，边界处的话可能被分到两段。

单条读取已缓存 MP4 时，设置 `videoStartSeconds` 可从指定秒数开始最多读 45 秒，源文件限 32 MiB。大于 8 MiB 的视频需要指定时段。批量读取使用原有的 4 MiB 共用额度。视觉模式最多返回两张取样图。设置 `extractText: true` 可同时拿字幕和画面文字，也可用 `output: "text"` 只拿文字。与该段相交的内嵌字幕保留完整文本，`analysis.subtitles.cues` 的时间裁剪到当前时段。用 `analysis.videoSegment.nextStartSeconds` 续读。启用转录时，音轨默认从该时段开始，显式 `speechStartSeconds` 优先。

`cacheStatus` 描述原生缓存及任务状态。未缓存且等待下载的附件会额外返回 `downloadAvailability`。`requestable` 可在本人要求时对已有监听授权的会话调用 `wechat_request_media_download`。`owner_approval_required` 表示明确选定的原图、高清标准图或 type 47 表情可以用管理页单次审批。ChatGPT 也可用审批卡，支持符合大小限制的大附件。`unauthorized` 表示当前路径缺少下载资格，`size_unverified` 表示无法事先核对大小，`size_limit` 表示标称大小超限，`unsupported` 表示此类型只支持读现有缓存。单次查询最多核对 8 个已有任务，明确指定 `assetId` 的附件优先。可核对时附原生任务状态和字节数。`download_status_unverified` 表示状态暂未核对，`cache_unverified` 表示尚缺可用的缓存回执。可用 `wechat_get_media` 指定附件再查。

批量读取没有已核验的缓存时，`selected` 优先给出能续读的附件。显式指定 `assetId` 时仍以该附件为准。`selected.downloadAvailability` 和 `selected.recovery` 指出下一步。`check_download` 用同一附件编号查询进度，`open_approval_page` 和 `show_approval_card` 需要本人确认。`media_expired` 表示此附件已过期，`media_download_failed` 保留可用的原生任务原因。图片清晰度依据已校验并成功读取的缓存，实际交付的图像以 MCP 媒体块为准。

未开始的可下载附件在微信离线时额外标记 `downloadBlockedBy: "wechat_connection"`。遇到 `wait_for_wechat` 时，等原微信账号恢复连接，再用同一附件编号重查。已有任务照常给出回执，现有缩略图也可继续读。

单条多模态读取、批量读取和整页媒体上下文的 `contentBlocks` 逐块记录网关发出的索引、类型和 MIME。客户端可对照实际收到的内容。若音频位置只出现文本，可按原附件编号用 `output: "text"`、`transcribe: true` 取得本机转录。遇到缺失的图像块，可用 `output: "text"` 和 `extractText: true` 运行本机 OCR。ChatGPT 若收到 `chatImageApproval`，可用其中的 `arguments` 为当前缓存 PNG 或 JPEG 打开原有附件卡，由本人批准后送入对话。低清缩略图仍应先检查 `imageQuality.higherResolution` 的可获取版本。

按需下载须指定精确附件，每账号一分钟最多四次。普通附件按原生标称大小执行 8 MiB 准入。文章、网页、引用卡片和视频号的 `link-preview` 封面仍须已有监听授权。原生客户端为这类封面执行 8 MiB 传输上限及公开地址校验。网关按缓存回执校验实际字节数与摘要。 [原生封面校验](https://github.com/thisnick/agent-wechat/blob/d0f3677dd997e22318550b911586ad0d5f067ae5/packages/native-client-rust/crates/wechat-protocol/src/link_thumbnail.rs) · [原生媒体接口](https://github.com/thisnick/agent-wechat/blob/d0f3677dd997e22318550b911586ad0d5f067ae5/packages/native-client-rust/crates/wechat-core/src/media_types.rs)

触发下载频控时，MCP 用 `retryAt` 给出可再试的时间。批准仍在有效期内时，可在原管理页入口或同一张 ChatGPT 卡继续。

向 ChatGPT 分享明确选定的未缓存原件时，可用 `downloadIfNeeded` 合并下载和分享审批。`downloadCount` 是待准备的原件数量。卡片起草阶段只核对附件信息，原生下载从本人确认开始。普通附件限 8 MiB。能由原生核对精确大小的 PDF 和 MP4 文件及原始视频，指定页码或时段后限 32 MiB。卡片仅交付所选页面或代表帧和字幕。下载中的无格式原图显示为 `image/*`，领取时只接受经过校验的静态 PNG 或 JPEG。整批附件通过校验之后才交付。 [原生附件下载](https://thisnick.github.io/agent-wechat/use/media/#download-files)

读取图片时，可省略 `assetId` 让工具按原图、高清标准图、缩略图的顺序选已缓存且可交付的副本。返回实际宽高、`visualSource` 和 `imageQuality`。缩略图若有更清晰的已知副本，`higherResolution` 优先给出能获取的副本，`nextAction` 给出可执行的下一步。`open_approval_page` 时用 `wechat_get_media` 传选定的 `assetId` 和 `downloadLink: true`，工具将返回 `awaiting_approval` 和管理页链接。本人批准后，重查同一份附件的缓存状态，或在管理页检查进度并领取一次原件。原图、高清标准图和原生 type 47 表情限 8 MiB，授权只覆盖所选消息里的这份附件。单次审批可对原生标记可重试的同一任务再试一次。

表情批量索引保留逐条错误与安全的 `nativeReason`。已缓存 GIF、WebP、APNG 可返回按序 JPEG、帧号、时间和时长。微信原生若只投影了 WXGF 静态预览，就返回该画面与 `native_preview_only`。原生未找到资源、来源受限或者未提供有效尺寸、散列及受支持的下载地址时，可在微信中打开原消息。 [原生表情说明](https://thisnick.github.io/agent-wechat/use/stickers/)

`wechat_get_messages` 可传 `mediaContext: {}`。历史消息和原分页游标照常返回，同页按原时间排序并附默认四条、最多八条缓存媒体的读取结果。缓存的 UTF-8 TXT 同页提供首段和续读游标。`withMediaBlocks` 统计带实际 MCP 内容块的消息，客户端是否消费对应类型要根据实际收到的内容判断。`withText` 统计有可用转录、字幕、OCR 或文档文字的消息。`withContent` 是这两类的并集。`unreadMessageIds` 表示没有任何可读内容，`pendingMessageIds` 表示本次因数量上限尚未尝试。`degradedMessageIds` 标记画面降级、转录不完整、正文还有游标、视频还有时段等情况。用原消息及附件编号和返回的游标、页码或秒数继续。Voice Live 只收到索引时可设 `output: "text"` 获取文字。已知是普通话可传 `speechLanguage: "zh"`。SenseVoice 对类似 `OO` 的短重复结果会标成 `uncertain`，第二种本机识别的候选仍需核对。

会话页中的媒体处理限时 35 秒。到时保留已经完成的附件与文字，未完成的条目带 `media_context_timed_out`。可用 `unreadMessageIds` 选出剩余项，通过 `wechat_get_media_batch` 精确补读。返回前仍会复核当前账号、OAuth 授权及保留期限。

`nativeAutoDownloadMaxBytes` 为 `0` 时，原生微信自动下载缩略图和语音。无法核对时返回 `null`，网关保留状态仍可查询。附件条目的 `autoDownloadAllowed` 来自已核验的原生资料，缓存可用性仍以条目的状态为准。 [原生自动下载规则](https://thisnick.github.io/agent-wechat/use/settings/#automatic-downloads)

已获准的新消息先记录加密引用。原生读取暂时失败时，本机按 5 秒、30 秒和 2 分钟的间隔重试，其他有效会话可以继续读取。实际重试会等到下一轮本机轮询及账号恢复在线。重试结束后，管理页和事件工具显示会话级异常。撤销监听会移除待读取的引用，被撤销的旧通知在重新开通后也不会重新显示。
