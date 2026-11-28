import type { Request, Response } from 'express';
import { NodeStreamableHTTPServerTransport, toNodeHandler } from '@modelcontextprotocol/node';
import { classifyInboundRequest, createMcpHandler } from '@modelcontextprotocol/server';
import type { McpServer } from '@modelcontextprotocol/server';
import { maxWechatRequestBytes } from './wechat-media.js';

export async function handleWechatMcp(req: Request, res: Response, createServer: () => McpServer) {
  const inbound = classifyInboundRequest({ httpMethod: req.method, body: req.body,
    protocolVersionHeader: req.get('mcp-protocol-version'), mcpMethodHeader: req.get('mcp-method'), mcpNameHeader: req.get('mcp-name') });
  if (inbound.kind !== 'legacy') {
    const handler = createMcpHandler(createServer, { legacy: 'reject', maxSubscriptions: 0 });
    try { await toNodeHandler(handler, { maxRequestBodySize: maxWechatRequestBytes })(req, res, req.body); }
    finally { await handler.close(); }
    return;
  }

  const server = createServer();
  const transport = new NodeStreamableHTTPServerTransport({ sessionIdGenerator: undefined, enableJsonResponse: true });
  res.once('close', () => { void server.close().catch(() => undefined); });
  await server.connect(transport);
  await transport.handleRequest(req, res, req.body);
}
