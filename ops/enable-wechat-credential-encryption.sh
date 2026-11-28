#!/usr/bin/env bash
set -Eeuo pipefail
umask 077

private=/var/lib/mcp-hub/.config/mcp-auth
base=/etc/mcp-hub
encrypted=$base/credentials
override=/etc/systemd/system/mcp-hub.service.d/30-encrypted-credentials.conf
template=$(dirname -- "$(realpath -- "$0")")/systemd/mcp-hub-encrypted-credentials.conf
release=$(dirname -- "$(realpath -- /opt/mcp-hub/app/dist)")
names=(auth.json wx.token wechat-data.key)
marker=systemd-encrypted

test "$(id -u)" = 0
case "$release" in /opt/mcp-hub/releases/*) ;; *) exit 2 ;; esac
test -f "$release/ops/verify-wechat-candidate.sh"
test -f "$template"
if (( $# > 1 )) || { (( $# == 1 )) && [[ $1 != --retire-plaintext ]]; }; then exit 2; fi

exec 9>/run/lock/stickos-wechat-rollout.lock
flock -n 9
systemctl is-active --quiet mcp-wx.service
systemctl is-active --quiet mcp-hub.service
systemctl is-active --quiet cloudflared.service
wx_pid=$(systemctl show -p MainPID --value mcp-wx.service)
cf_pid=$(systemctl show -p MainPID --value cloudflared.service)
test "$wx_pid" -gt 0
test "$cf_pid" -gt 0

same_credentials() {
    local name=$1
    systemd-creds --name="$name" decrypt "$2/$name.cred" - | cmp -s "$private/$name" -
}

ready() {
    local code
    for _ in $(seq 1 40); do
        if code=$(curl --noproxy '*' -s --max-time 1 -o /dev/null -w '%{http_code}' http://127.0.0.1:6175/wechat/manage/qr) \
            && [[ $code == 401 ]]; then return 0; fi
        sleep .25
    done
    return 1
}

encrypted_service_ready() {
    local process
    ready
    test "$(systemctl show -p MainPID --value mcp-wx.service)" = "$wx_pid"
    test "$(systemctl show -p MainPID --value cloudflared.service)" = "$cf_pid"
    process=$(systemctl show -p MainPID --value mcp-hub.service)
    test "$process" -gt 0
    grep -zqx 'MCP_HUB_SYSTEMD_CREDENTIALS=1' "/proc/$process/environ"
    for name in "${names[@]}"; do
        test -f "/proc/$process/root/run/credentials/mcp-hub.service/$name"
    done
}

if [[ ${1:-} == --retire-plaintext ]]; then
    cmp -s -- "$template" "$override"
    encrypted_service_ready
    for name in "${names[@]}"; do
        test -f "$private/$name" && test ! -L "$private/$name"
        test "$(stat -c '%a %U' "$encrypted/$name.cred")" = '600 root'
        if printf '%s\n' "$marker" | cmp -s "$private/$name" -; then continue; fi
        test "$(stat -c '%a %U' "$private/$name")" = '600 mcp-hub'
        same_credentials "$name" "$encrypted"
    done
    for name in "${names[@]}"; do
        if printf '%s\n' "$marker" | cmp -s "$private/$name" -; then continue; fi
        same_credentials "$name" "$encrypted"
        staged_marker=$(mktemp "$private/.encrypted.XXXXXXXX")
        printf '%s\n' "$marker" > "$staged_marker"
        mv -fT -- "$staged_marker" "$private/$name"
    done
    printf 'Encrypted credentials retained at %s. Legacy paths contain initialization markers.\n' "$encrypted"
    exit 0
fi

test ! -e "$override" && test ! -L "$override"
install -d -o root -g root -m 0700 "$base"
stage=
staged_override=
applied=0
restore() {
    local code=$?
    trap - EXIT
    if (( code != 0 && applied )); then
        unlink -- "$override"
        systemctl daemon-reload
        systemctl restart mcp-hub.service
        ready
        printf 'Gateway restored to the previous credential mode\n' >&2
    fi
    if [[ -n $staged_override ]]; then unlink -- "$staged_override"; fi
    if [[ -n $stage ]]; then rm -rf -- "$stage"; fi
    exit "$code"
}
trap restore EXIT

if [[ -d $encrypted && ! -L $encrypted ]]; then
    source=$encrypted
else
    test ! -e "$encrypted" && test ! -L "$encrypted"
    stage=$(mktemp -d "$base/.credentials.XXXXXXXX")
    source=$stage
    for name in "${names[@]}"; do
        test -f "$private/$name" && test ! -L "$private/$name"
        test "$(stat -c '%a %U' "$private/$name")" = '600 mcp-hub'
        systemd-creds --with-key=host --name="$name" encrypt "$private/$name" "$source/$name.cred" >/dev/null
        chmod 0600 -- "$source/$name.cred"
    done
fi

for name in "${names[@]}"; do
    test -f "$source/$name.cred" && test ! -L "$source/$name.cred"
    test "$(stat -c '%a %U' "$source/$name.cred")" = '600 root'
    same_credentials "$name" "$source"
done
bash "$release/ops/verify-wechat-candidate.sh" "$release" "$source"

if [[ -n $stage ]]; then
    mv -T -- "$stage" "$encrypted"
    stage=
fi
backup="/root/mcp-hub/backups/$(date -u +%Y%m%dT%H%M%SZ)/wechat-encrypted-credentials"
install -d -o root -g root -m 0700 "$backup"
for name in "${names[@]}"; do
    install -o root -g root -m 0600 -- "$encrypted/$name.cred" "$backup/$name.cred"
    same_credentials "$name" "$backup"
done
install -o root -g root -m 0600 -- "$template" "$backup/systemd.conf"
install -d -o root -g root -m 0755 "$(dirname -- "$override")"
staged_override=$(mktemp "$(dirname -- "$override")/.wechat-credential-override.XXXXXXXX")
install -o root -g root -m 0644 -- "$template" "$staged_override"
mv -T -- "$staged_override" "$override"
staged_override=
applied=1
systemctl daemon-reload
systemctl restart mcp-hub.service
encrypted_service_ready
printf 'Gateway now loads %s via systemd. Original credential files await retirement after the client check.\n' "$encrypted"
printf 'Encrypted rollback copy %s\n' "$backup"
