import assert from 'node:assert/strict';
import test from 'node:test';
import { Client } from '@modelcontextprotocol/sdk/client/index.js';
import { InMemoryTransport, McpServer } from '@modelcontextprotocol/server';
import { z } from 'zod';
import { auditedWechatRegistration } from '../dist/wechat-tool-audit.js';

test('tool errors are auditable without logging caller input, output, media or exception details', async t => {
  const entries = [];
  t.mock.method(console, 'warn', line => entries.push(JSON.parse(line)));
  const server = new McpServer({ name: 'audit-test', version: '1' });
  const register = auditedWechatRegistration(server);
  const privateValue = 'synthetic_private_identifier';
  const text = { type: 'text', text: privateValue };
  const image = { type: 'image', mimeType: 'image/png', data: 'c3ludGhldGlj' };
  register('wechat_get_media', {
    inputSchema: { mode: z.enum(['success', 'known', 'untrusted', 'throws']), key: z.string() },
  }, async ({ mode, key }, ctx) => {
    assert.ok(ctx.mcpReq.signal);
    assert.equal(key, privateValue);
    if (mode === 'throws') throw new Error(privateValue);
    if (mode === 'success') return { content: [text, image] };
    const code = mode === 'known' ? 'media_not_cached' : privateValue;
    return { isError: true, structuredContent: { error: code, detail: privateValue }, content: [text] };
  });
  register('wechat_get_connection_status', {}, ctx => {
    assert.ok(ctx.mcpReq.signal);
    return { content: [text] };
  });
  const [clientTransport, serverTransport] = InMemoryTransport.createLinkedPair();
  const client = new Client({ name: 'audit-client', version: '1' });
  t.after(async () => { await client.close(); await server.close(); });
  await server.connect(serverTransport);
  await client.connect(clientTransport);
  const call = mode => client.callTool({ name: 'wechat_get_media', arguments: { mode, key: privateValue } });
  assert.deepEqual((await call('success')).content, [text, image]);
  assert.deepEqual((await client.callTool({ name: 'wechat_get_connection_status' })).content, [text]);
  assert.deepEqual(entries, []);
  assert.equal((await call('known')).structuredContent.error, 'media_not_cached');
  assert.equal((await call('untrusted')).structuredContent.error, privateValue);
  assert.equal((await call('throws')).isError, true);
  // Schema validation and unknown method names never enter registered callbacks.
  assert.equal((await call(privateValue)).isError, true);
  await assert.rejects(client.callTool({ name: privateValue }));
  assert.deepEqual(entries, ['media_not_cached', 'other_tool_error', 'handler_exception'].map(reason =>
    ({ event: 'wechat_tool_failure', tool: 'wechat_get_media', reason })));
});
