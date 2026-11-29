import assert from 'node:assert/strict';
import { lookup } from 'node:dns/promises';
import { isAbsolute } from 'node:path';
import { pathToFileURL } from 'node:url';

const [bundle, endpointValue, ...extra] = process.argv.slice(2);
assert.ok(bundle && isAbsolute(bundle) && endpointValue && !extra.length, 'Usage: node ops/verify-gemini-cli-discovery.mjs <absolute Gemini CLI bundle path> <HTTPS MCP URL>');
const endpoint = new URL(endpointValue);
assert.ok(endpoint.protocol === 'https:' && !endpoint.username && !endpoint.password && !endpoint.search && !endpoint.hash,
  'Use the HTTPS MCP URL without credentials, a query or a fragment.');

const { MCPOAuthProvider } = await import(pathToFileURL(bundle).href);
assert.equal(typeof MCPOAuthProvider, 'function', 'The Gemini CLI bundle does not export its MCP OAuth provider.');

const report = { resource: endpoint.href };
let stage = 'dns';
try {
  const addresses = await lookup(endpoint.hostname, { all: true });
  report.dnsAddresses = addresses.length;
  report.benchmarkDnsAddresses = addresses.filter(({ address, family }) =>
    family === 4 ? /^198\.(18|19)\./.test(address) : /^2001:0*2:(?::|0{1,4}:)/i.test(address)).length;

  stage = 'challenge';
  const response = await fetch(endpoint, { method: 'HEAD', redirect: 'error', signal: AbortSignal.timeout(12_000) });
  report.httpStatus = response.status;
  assert.equal(response.status, 401);
  const resourceMetadata = new URL('/.well-known/oauth-protected-resource' + endpoint.pathname, endpoint);
  const challenge = response.headers.get('www-authenticate');
  assert.ok(challenge?.startsWith('Bearer ') && challenge.includes('resource_metadata="' + resourceMetadata.href + '"'));

  stage = 'discovery';
  const provider = new MCPOAuthProvider();
  const metadata = await provider.discoverOAuthFromMCPServer(endpoint.href);
  const issuer = metadata?.issuer;
  assert.ok(issuer === endpoint.origin || issuer === endpoint.origin + '/oauth/wechat');
  const endpoints = issuer === endpoint.origin ? issuer + '/oauth' : issuer;
  assert.equal(metadata.authorizationUrl, endpoints + '/authorize');
  assert.equal(metadata.registrationUrl, endpoints + '/register');
  assert.equal(metadata.tokenUrl, endpoints + '/token');
  assert.equal(metadata?.authorizationResponseIssParameterSupported, true);
  assert.equal(provider.buildResourceParam(endpoint.href), endpoint.href);

  const issuerPath = new URL(issuer).pathname.replace(/\/$/, '');
  const issuerUrl = new URL('/.well-known/oauth-authorization-server' + issuerPath, endpoint);
  const discovery = await fetch(issuerUrl, { redirect: 'error', signal: AbortSignal.timeout(12_000) });
  assert.equal(discovery.status, 200);
  const document = await discovery.json();
  assert.equal(document.issuer, issuer);
  assert.ok(document.code_challenge_methods_supported?.includes('S256'));
  if (issuerPath) assert.deepEqual(document.scopes_supported, ['wechat:read', 'wechat:send', 'offline_access']);
  Object.assign(report, { status: 'discovered', issuer: metadata.issuer, registration: true, pkce: 'S256', issuerCallback: true });
} catch (error) {
  const dnsBlocked = stage === 'discovery' && report.benchmarkDnsAddresses > 0 && error?.name === 'OAuthSecurityError';
  report.status = dnsBlocked ? 'benchmark_dns_blocked' : stage + '_failed';
  report.error = error?.name ?? 'Error';
  process.exitCode = 1;
}
console.log(JSON.stringify(report));
