#!/usr/bin/env bash
set -Eeuo pipefail
umask 077

private=/var/lib/mcp-hub/.config/mcp-auth
release=$(realpath -- "$1")
verify=$release/ops/verify-wechat-origin.mjs
test -f "$verify"
shift

verify_args=()
if [[ ${1:-} == --require-bound-account ]]; then
    verify_args+=(--require-bound-account)
    shift
fi

if (( $# == 0 )); then
    exec runuser -u mcp-hub -- env MCP_AUTH_CONFIG="$private/auth.json" MCP_HUB_CONFIG="$private/hub.json" \
        /usr/bin/node "$verify" "${verify_args[@]}"
fi

test "$#" -eq 1
source=$(realpath -- "$1")
exec systemd-run --quiet --collect --wait --pipe --service-type=exec --uid=mcp-hub --gid=mcp-hub \
    --property=UMask=0077 --property=NoNewPrivileges=yes --property=PrivateTmp=yes \
    --property=ProtectHome=yes --property=ProtectSystem=strict --property=ReadWritePaths=/var/lib/mcp-hub \
    --property=MemorySwapMax=0 --property=LimitCORE=0 --property=CoredumpFilter=0x0 \
    --property="LoadCredentialEncrypted=auth.json:$source/auth.json.cred" \
    --property="LoadCredentialEncrypted=wx.token:$source/wx.token.cred" \
    --property="LoadCredentialEncrypted=wechat-data.key:$source/wechat-data.key.cred" \
    --setenv=MCP_HUB_SYSTEMD_CREDENTIALS=1 --setenv="MCP_AUTH_CONFIG=$private/auth.json" \
    --setenv="MCP_HUB_CONFIG=$private/hub.json" /usr/bin/node "$verify" "${verify_args[@]}"
