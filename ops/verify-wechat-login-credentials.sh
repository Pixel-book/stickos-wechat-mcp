#!/usr/bin/env bash
set -Eeuo pipefail
umask 077

test "$(id -u)" = 0
test "$#" = 1
release=$(realpath -- "$1")
test -f "$release/dist/wechat-login.js"
test -f "$release/ops/verify-wechat-login-credentials.mjs"
test -d "$release/node_modules"

work=$(mktemp -d /var/lib/stickos-sealed-login-check.XXXXXXXX)
case "$work" in /var/lib/stickos-sealed-login-check.*) ;; *) exit 2 ;; esac
trap 'rm -rf -- "$work"' EXIT
bundle=$work/app
isolated=/opt/stickos-login-test
encrypted=$work/encrypted
install -d -m 0755 "$bundle" "$bundle/ops" "$bundle/dist" "$bundle/node_modules"
install -d -m 0700 "$encrypted"
install -m 0644 "$release/package.json" "$bundle/package.json"
install -m 0644 "$release/ops/verify-wechat-login-credentials.mjs" "$bundle/ops/"
cp -a -- "$release/dist/." "$bundle/dist/"
cp -a -- "$release/node_modules/." "$bundle/node_modules/"
chmod -R a+rX,go-w "$bundle"

names=(wx-login-portal.token wx-login-primary-login.token wx-login-primary-read.token wx-login-state.key)
credentials=()
for name in "${names[@]}"; do
    if [[ $name == wx-login-state.key ]]; then
        /usr/bin/node --input-type=module -e "import {randomBytes} from 'node:crypto'; process.stdout.write(randomBytes(32).toString('base64url'))"
    else
        openssl rand -hex 32
    fi | systemd-creds --with-key=host --name="$name" encrypt - "$encrypted/$name.cred"
    chmod 0600 "$encrypted/$name.cred"
    credentials+=(--property="LoadCredentialEncrypted=$name:$encrypted/$name.cred")
done
if systemd-creds --name=wx-login-state.key decrypt "$encrypted/wx-login-primary-login.token.cred" - >/dev/null 2>&1; then
    printf '%s\n' 'A ciphertext was accepted under a different role.' >&2
    exit 1
fi

protection=(--quiet --collect --wait --pipe --service-type=exec --property=DynamicUser=yes --property=PrivateNetwork=yes
    --property=UMask=0077 --property=NoNewPrivileges=yes --property=PrivateTmp=yes --property=ProtectHome=yes
    --property=ProtectSystem=strict --property=MemorySwapMax=0 --property=LimitCORE=0 --property=CoredumpFilter=0x0
    --property="RestrictAddressFamilies=AF_UNIX AF_INET" --property=IPAddressDeny=any --property=IPAddressAllow=127.0.0.1/32
    --property=TemporaryFileSystem=/opt:ro --property="BindReadOnlyPaths=$bundle:$isolated"
    --setenv=MCP_HUB_SYSTEMD_CREDENTIALS=1 --working-directory="$isolated")
tag=${work##*.}
systemd-run "${protection[@]}" --unit="wx-login-check-$tag" "${credentials[@]}" \
    /usr/bin/node "$isolated/ops/verify-wechat-login-credentials.mjs"
systemd-run "${protection[@]}" --unit="wx-portal-check-$tag" "${credentials[0]}" \
    /usr/bin/node --input-type=module -e '
      import assert from "node:assert/strict";
      import { readdir } from "node:fs/promises";
      import { join } from "node:path";
      import { credentialDirectory, readBearer } from "./dist/config.js";
      assert.notEqual(process.getuid(), 0);
      assert.deepEqual(await readdir(process.env.CREDENTIALS_DIRECTORY), ["wx-login-portal.token"]);
      assert.ok(readBearer(join(credentialDirectory, "wx-login-portal.token")));
      console.log("Gateway-side unit could read its portal credential and received no login privileges.");
    '
