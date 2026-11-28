# StickOS 微信 MCP

自托管微信 MCP 网关。通过本机 [agent-wechat](https://github.com/thisnick/agent-wechat) 读取微信消息和附件，使用 OAuth、TOTP 和分会话权限控制远程访问。

- 最近会话、消息搜索、联系人、群聊、未读和撤回事件。
- 按需读取原生缓存及获批附件。支持图片、音频和本地文档提取。
- 监听、长期留存和发送分别授权。文本可设置逐条审批或长期授权。
- 手机管理页支持微信状态查询及受保护的登录。未授权长期保存的网关副本最多保留七天。

## 运行

使用 Node.js 20 或更新版本。正式部署使用 Linux，后端监听 `127.0.0.1`。按 [部署指南](docs/OPERATIONS.md) 创建专用账号、配置回环服务和 HTTPS 入口。

```sh
npm ci
npm test
```

`npm run test:native -- /path/to/wx-dev` 使用固定版本的 Rust 模拟器验证登录、读写和媒体。测试夹具是合成素材，可在没有正式微信账号和凭据的环境运行。参见 [agent-wechat 模拟器](https://github.com/thisnick/agent-wechat/blob/d0f3677dd997e22318550b911586ad0d5f067ae5/packages/native-client-rust/crates/wechat-simulator/README.md)。

## 访问

- MCP 使用 `https://mcp.example.test/wechat/mcp` 格式。
- 手机管理入口使用同域的 `/wechat/manage`，需要验证器动态码。
- [公开代码评审与发布流程](docs/REVIEW.md)
- [工具清单与客户端兼容性](docs/TOOLS.md) 说明权限、附件输出和未覆盖的原生能力。

网关负责自身创建的副本。微信原生资料库和 AI 客户端各自适用其留存规则。图片、音频等内容是否进入模型上下文取决于宿主支持。

本仓库只发布网关源码和合成测试素材，采用 [MIT 许可证](LICENSE)。agent-wechat、可选媒体工具及模型独立安装并适用各自的许可证。
