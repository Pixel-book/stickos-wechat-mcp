#!/usr/bin/env bash
set -euo pipefail
umask 077

build=$(realpath -- "${1:-.}")
test -f "$build/dist/wechat-event-transport.js"
work=$(mktemp -d /tmp/stickos-event-tls.XXXXXXXX)
case "$work" in /tmp/stickos-event-tls.*) ;; *) exit 2 ;; esac
trap 'rm -rf -- "$work"' EXIT

openssl req -x509 -newkey rsa:2048 -nodes -days 1 \
  -subj /CN=dot-callback.stickos.test -addext 'subjectAltName=DNS:dot-callback.stickos.test' \
  -keyout "$work/key.pem" -out "$work/cert.pem" >/dev/null 2>&1
cp /etc/hosts "$work/hosts"
# This address exists only on loopback inside the isolated test namespace.
printf '\n93.184.216.34 dot-callback.stickos.test\n127.0.0.1 local-callback.stickos.test\n' >> "$work/hosts"

cat > "$work/verify.mjs" <<'NODE'
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { createServer } from 'node:https';
import { pathToFileURL } from 'node:url';

const [work, build] = process.argv.slice(2);
const { postEventWebhook } = await import(pathToFileURL(build + '/dist/wechat-event-transport.js'));
const origin = 'https://dot-callback.stickos.test';
const received = [];
const server = createServer({ cert: readFileSync(work + '/cert.pem'), key: readFileSync(work + '/key.pem') }, async (req, res) => {
  assert.equal(req.headers.host, 'dot-callback.stickos.test');
  assert.equal(req.socket.servername, 'dot-callback.stickos.test');
  assert.equal(req.method, 'POST');
  let body = '';
  for await (const part of req) body += part;
  received.push([req.url, body]);
  if (req.url === '/redirect') {
    res.writeHead(302, { Location: origin + '/unexpected' });
    return res.end();
  }
  res.end('{"status":"received"}');
});

await new Promise(resolve => server.listen(443, '93.184.216.34', resolve));
try {
  const payload = '{"type":"verification","challenge":"synthetic"}';
  const send = (url, permitted = () => true) => postEventWebhook(new URL(url), payload,
    { 'Content-Type': 'application/json' }, permitted, AbortSignal.timeout(9000));
  assert.deepEqual(await send(origin + '/accept'), { status: 200, body: '{"status":"received"}' });
  assert.equal((await send(origin + '/redirect')).status, 302);
  let checked = 0;
  await assert.rejects(send(origin + '/stopped', () => ++checked === 1), /callback_unavailable/);
  assert.equal(checked, 2);
  await assert.rejects(send('https://local-callback.stickos.test/'), /callback_unavailable/);
  assert.deepEqual(received, [['/accept', payload], ['/redirect', payload]]);
  console.log('Pinned HTTPS, original TLS hostname, no redirect forwarding, and authorization recheck before the body all passed.');
} finally {
  await new Promise(resolve => server.close(resolve));
}
NODE

unshare --net --mount --propagation private bash -ceu '
  ip link set lo up
  ip addr add 93.184.216.34/32 dev lo
  mount --bind "$1/hosts" /etc/hosts
  NODE_EXTRA_CA_CERTS="$1/cert.pem" "${STICKOS_EVENT_NODE:-node}" "$1/verify.mjs" "$1" "$2"
' -- "$work" "$build"
