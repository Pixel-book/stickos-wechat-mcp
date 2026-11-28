#!/usr/bin/env bash
set -Eeuo pipefail
umask 077

app=/opt/mcp-hub/app
encrypted=/etc/mcp-hub/credentials
override=/etc/systemd/system/mcp-hub.service.d/30-encrypted-credentials.conf
hub_config=/var/lib/mcp-hub/.config/mcp-auth/hub.json

test "$(id -u)" = 0
release=$(realpath -- "$1")
case "$release" in /opt/mcp-hub/releases/*) ;; *) exit 2 ;; esac
test -f "$release/dist/main.js"
test -f "$release/ops/verify-wechat-origin.mjs"
test -f "$release/ops/stop-idle-wechat-gateway.mjs"

exec 9>/run/lock/stickos-wechat-rollout.lock
flock -n 9
systemctl is-active --quiet mcp-wx.service
systemctl is-active --quiet mcp-hub.service
wx_pid=$(systemctl show -p MainPID --value mcp-wx.service)
test "$wx_pid" -gt 0
test -L "$app/dist"
previous=$(realpath -- "$app/dist")
case "$previous" in /opt/mcp-hub/releases/*/dist) ;; *) exit 2 ;; esac
test -f "$previous/main.js"
test "$previous" != "$release/dist"
test ! -e "$app/dist.next" && test ! -L "$app/dist.next"

state_db=$(runuser -u mcp-hub -- env "MCP_HUB_CONFIG=$hub_config" /usr/bin/node --input-type=module -e '
  import { pathToFileURL } from "node:url";
  const { readHubConfig, assertPrivateFile } = await import(pathToFileURL(process.argv[1]).href);
  const { statePath } = readHubConfig();
  assertPrivateFile(statePath);
  process.stdout.write(statePath);
' "$release/dist/config.js")

if [[ -f $override ]]; then
    bash "$release/ops/verify-wechat-candidate.sh" "$release" --require-bound-account "$encrypted"
else
    bash "$release/ops/verify-wechat-candidate.sh" "$release" --require-bound-account
fi

ready() {
    for _ in $(seq 1 40); do
        if curl --noproxy '*' -fs --max-time 1 http://127.0.0.1:6175/wechat/manage >/dev/null; then return 0; fi
        sleep .25
    done
    return 1
}

backup="/root/mcp-hub/backups/$(date -u +%Y%m%dT%H%M%SZ)/wechat-gateway-refresh"
install -d -m 0700 "$backup"
ln -s -- "$previous" "$backup/dist"
stopping=0
restore() {
    local code=$?
    trap - EXIT
    if (( code != 0 && stopping )) && [[ $(realpath -- "$app/dist") == "$release/dist" ]]; then
        /usr/bin/node "$release/ops/stop-idle-wechat-gateway.mjs" "$state_db"
        if test -L "$app/dist.next"; then unlink "$app/dist.next"; fi
        ln -s -- "$previous" "$app/dist.next"
        mv -fT -- "$app/dist.next" "$app/dist"
        systemctl start mcp-hub.service
        ready
        printf 'Previous gateway restored from %s\n' "$backup"
    elif (( code != 0 && stopping )) && ! systemctl is-active --quiet mcp-hub.service; then
        systemctl start mcp-hub.service
        ready
    fi
    if test -L "$app/dist.next"; then unlink "$app/dist.next"; fi
    exit "$code"
}
trap restore EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

stopping=1
/usr/bin/node "$release/ops/stop-idle-wechat-gateway.mjs" "$state_db"
ln -s -- "$release/dist" "$app/dist.next"
mv -fT -- "$app/dist.next" "$app/dist"
systemctl start mcp-hub.service
ready
test "$(curl --noproxy '*' --max-time 4 --silent --output /dev/null --write-out '%{http_code}' http://127.0.0.1:6175/wechat/manage/qr)" = 401
test "$(systemctl show -p MainPID --value mcp-wx.service)" = "$wx_pid"
test "$(ss -H -ltn 'sport = :6175' | awk '{print $4}')" = 127.0.0.1:6175
printf 'Release %s running; rollback at %s; native PID unchanged\n' "$(basename "$release")" "$backup"
