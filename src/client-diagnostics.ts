import { SUPPORTED_PROTOCOL_VERSIONS } from '@modelcontextprotocol/sdk/types.js';
import type { RequestHandler } from 'express';
import { sha256 } from './credentials.js';
import { oauthMetadataPath, resourceMetadataBase } from './oauth.js';
import type { Principal, Resource } from './oauth.js';

const methods = new Set(['GET', 'POST', 'DELETE', 'OPTIONS']);
const rpcMethods = new Set(['initialize', 'notifications/initialized', 'server/discover', 'ping',
  'tools/list', 'tools/call', 'resources/list', 'resources/templates/list', 'resources/read',
  'prompts/list', 'apps/list', 'events/list', 'events/subscribe', 'events/unsubscribe']);
// Record recognized proposals without claiming support for MCP 2.0.
const versions = new Set([...SUPPORTED_PROTOCOL_VERSIONS, '2026-07-28']);
const grantTypes = new Set(['authorization_code', 'refresh_token']);

function category(value: unknown, allowed: Set<string>) {
  return value === undefined ? undefined : typeof value === 'string' && allowed.has(value) ? value : 'other';
}

export function clientDiagnostics(resources: readonly Resource[], until: number, now: () => number): RequestHandler {
  const mcp = new Map(resources.map(resource => [resource.path, resource.name]));
  const metadata = new Map(resources.map(resource => [resourceMetadataBase + resource.path, resource.name]));
  const byUrl = new Map(resources.map(resource => [resource.url, resource.name]));
  const oauth = new Map<string, { stage: string; resource?: string }>();
  function issuerRoutes(path: string, resource?: string) {
    const endpoints = path || '/oauth';
    oauth.set(oauthMetadataPath + path, { stage: 'issuer_metadata', resource });
    if (path) oauth.set(path + oauthMetadataPath, { stage: 'issuer_metadata', resource });
    for (const stage of ['register', 'authorize', 'token', 'revoke']) {
      oauth.set(endpoints + '/' + stage, { stage, resource });
    }
  }
  issuerRoutes('');
  for (const resource of resources) {
    if (resource.issuerPath) issuerRoutes(resource.issuerPath, resource.name);
  }
  oauth.set(resourceMetadataBase, { stage: 'resource_metadata' });
  return (req, res, next) => {
    if (now() >= until) { next(); return; }
    const mcpResource = mcp.get(req.path);
    const metadataResource = metadata.get(req.path);
    const endpoint = oauth.get(req.path);
    const stage = mcpResource ? 'mcp' : metadataResource ? 'resource_metadata' : endpoint?.stage;
    if (stage) res.once('finish', () => {
      const principal = res.locals.principal as Principal | undefined;
      const rpc = mcpResource && req.is('application/json') && !Buffer.isBuffer(req.body)
        ? category(req.body?.method, rpcMethods) : undefined;
      const target = stage === 'authorize' || stage === 'token' ? (req.method === 'GET' ? req.query.resource : req.body?.resource) : undefined;
      const requestedResource = typeof target === 'string' ? byUrl.get(target) : undefined;
      const resource = mcpResource ?? metadataResource ?? endpoint?.resource ?? requestedResource;
      console.info(JSON.stringify({
        event: 'client_diagnostic', stage, method: category(req.method, methods), status: res.statusCode, resource,
        client: principal ? sha256(principal.clientId).slice(0, 12) : undefined,
        rpc, headerVersion: mcpResource ? category(req.get('mcp-protocol-version'), versions) : undefined,
        offeredVersion: rpc === 'initialize' ? category(req.body?.params?.protocolVersion, versions) : undefined,
        grant: stage === 'token' ? category(req.body?.grant_type, grantTypes) : undefined,
        target: target === undefined ? undefined : requestedResource ? 'known' : 'other',
      }));
    });
    next();
  };
}
