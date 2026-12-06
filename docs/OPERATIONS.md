# 部署和维护

## 回环服务

| 组件 | 本地地址 | 职责 |
| --- | --- | --- |
| agent-wechat | `127.0.0.1:6174` | 微信登录、账号资料和原生消息操作 |
| StickOS | `127.0.0.1:6175` | OAuth、MCP、手机管理页和网关数据 |
| 可选登录代理 | `127.0.0.1:6176` | 用独立的登录令牌操作已绑定的原生账号 |

独立安装 [agent-wechat](https://thisnick.github.io/agent-wechat/setup/install/)。按 [官方连接说明](https://thisnick.github.io/agent-wechat/setup/connect/) 建独立测试账号并完成手机确认。用 `ops/wx-server.toml` 的参数设置本机监听。生产采用专用服务账号，网关令牌仅需要 `read,media,send`，且只绑定一个账号。原生拥有者令牌用于签发受限令牌，保存路径应位于网关运行账号的权限之外。

安装依赖后运行 `npm run build`。从 [网关配置示例](../ops/hub.example.json) 创建 `hub.json`。将 `publicOrigin` 换成自己的 HTTPS 域名，填入准确的原生账号编号，并核对存储目录和 Scoped Token 路径。网关通过 `MCP_HUB_CONFIG` 指定配置文件，默认读取 `~/.config/mcp-auth/hub.json`。配置和凭据设为 `0600`，目录设为 `0700`。

用 `npm run auth:init` 在私有交互式终端绑定验证器并保存应急恢复码。网关默认读取 `~/.config/mcp-auth/auth.json`，也可用 `MCP_AUTH_CONFIG` 指定。按 [令牌工具](../src/wx-token.ts) 的参数，在交互终端用 `npm run wx:token -- <account-id>` 签发网关受限令牌。该工具接受 `MCP_WX_OWNER_TOKEN_FILE`、`MCP_WX_TOKEN_FILE`、`MCP_WX_BIN` 和 `MCP_WX_CONFIG`。如启用微信管理，按配置模板设置一个独立的资料库密钥文件，用 Node.js 生成 32 字节随机值，转为 43 个字符的 Base64URL 后用 `0600` 文件保存。

运行 `npm start` 可先检查回环入口。[systemd 模板](../ops/systemd) 适用于示例的目录和账号布局。应用它们之前，核对用户、目录、执行文件和可写路径，并按实际安装位置调整。

## HTTPS 和客户端

将自己的 HTTPS 隧道指到 `http://127.0.0.1:6175`。参考 [Cloudflare 规则](../ops/ingress.example.yml) 或 [Nginx 片段](../ops/nginx-mcp-hub.conf.example)，确保 MCP 流式响应关闭缓冲。按信任的前置代理选择配置中的 `proxy`，本地直连用 `direct`。后端端口面向回环。

| 检查项 | 期望 |
| --- | --- |
| 匿名访问 `/wechat/mcp` | `401` 和路径级 `resource_metadata` |
| `/.well-known/oauth-protected-resource/wechat/mcp` | 资源地址等于已配置的公网 MCP URL |
| `/.well-known/oauth-authorization-server` | 发布 OAuth 端点和 `S256` |
| `/wechat/manage` | 展示验证器登录入口 |
| 匿名访问 `/wechat/manage/qr` | `401` |

同一个网关部署微信和其他 MCP 时，微信资源发现指向 `/oauth/wechat`。先按 Cloudflare 示例放行微信签发方的两种元数据路径和四个 OAuth 端点，再更新网关。已有根签发方的授权继续用于各自的资源。单独部署微信的网关在资源发现中仍发布根签发方。 [OAuth 发现标准](https://datatracker.ietf.org/doc/html/rfc8414#section-3) · [Gemini 发现路径](https://developers.google.com/connected-apps/mcp/oauth#how_gemini_mcp_fetches_the_configuration_json)

在支持自定义 MCP 的客户端中填公网 MCP URL，走 OAuth 和验证器授权。客户端有写入或操作确认时遵守其流程。Gemini CLI 可用远程 HTTP 条目，以下片段使用对应部署的实际地址。

```json
{
  "mcpServers": {
    "stickos-wechat": {
      "httpUrl": "https://mcp.example.test/wechat/mcp",
      "oauth": { "enabled": true },
      "trust": false
    }
  }
}
```

## 登录、权限和备份

手机管理页可以配置监听、长期留存和发送。普通文本可为单独会话开启长期发送授权。普通 Chat 可为尚未配置权限的已核实联系人或群聊显示一次性文本确认卡。点击确认只批准卡上的这一条。保存为禁止发送的对象会被拦截。旧版本全关时曾删除规则，无法由现有数据库区分这类记录与从未配置的会话。引用、附件和批量发送按条审批。可选登录代理使用独立的凭据和资料库，参见 [代理配置](../ops/wechat-login.example.json) 及 systemd 模板。网关启用 `autoPrepare` 时，每次需要重新登录会自动尝试一次已保存设备，之后由本人在聊天中发起重试。确认动作仍通过手机微信完成。

升级前保留固定提交构建、配置和受保护的证书凭据。使用独立的合成环境跑 `npm test`。有固定版原生二进制时，执行 `npm run test:native -- /path/to/wx-dev`。生产发布优先使用只读探活。版本回滚恢复代码及配置，历史副本的恢复须先按原接收时间清理过期数据。
