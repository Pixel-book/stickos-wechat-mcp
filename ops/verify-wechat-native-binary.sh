#!/usr/bin/env bash
set -Eeuo pipefail
umask 077

if [[ ${1:-} != --isolated ]]; then
    if [[ $# != 3 || ! $2 =~ ^[a-f0-9]{64}$ || ! $3 =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]]; then
        echo 'Usage: bash verify-wechat-native-binary.sh /path/to/wx sha256 version' >&2
        exit 2
    fi
    binary=$(realpath -- "$1")
    script=$(realpath -- "$0")
    test -x "$binary"
    printf '%s  %s\n' "$2" "$binary" | sha256sum --check --status
    unit=stickos-wx-native-check-$$
    exec systemd-run --unit="$unit" --quiet --wait --collect --pipe --service-type=exec \
        --property=DynamicUser=yes --property=PrivateNetwork=yes --property=PrivateTmp=yes \
        --property=ProtectHome=yes --property=ProtectSystem=strict --property=NoNewPrivileges=yes \
        --property='InaccessiblePaths=-/var/lib/mcp-wx -/var/lib/mcp-hub -/etc/mcp-wx -/etc/mcp-hub' \
        --property="RuntimeDirectory=$unit" --property=RuntimeDirectoryMode=0700 --property=RuntimeMaxSec=45 \
        --property=UMask=0077 --property=MemorySwapMax=0 --property=LimitCORE=0 --property=CoredumpFilter=0x0 \
        /bin/bash "$script" --isolated "$binary" "$3"
fi

binary=$2
version=$3
scratch=${RUNTIME_DIRECTORY:?}
[[ $scratch =~ ^/run/stickos-wx-native-check-[0-9]+$ ]]
test "$(id -u)" != 0
test "$(awk -F ':' 'NR > 2 {gsub(/ /, "", $1); print $1}' /proc/net/dev)" = lo
test "$(stat -c '%a' "$scratch")" = 700
test "$(stat -c '%u' "$scratch")" = "$(id -u)"
cd -- "$scratch"
printf 'schemaVersion = 1\nlisten = "127.0.0.1:6174"\ndataDir = "%s/store"\n' "$scratch" > server.toml
test ! -e store
"$binary" --json version > version.json
"$binary" --json serve --server-config "$scratch/server.toml" > stdout.log 2> stderr.log &
daemon=$!
trap 'kill "$daemon" 2>/dev/null || true; wait "$daemon" 2>/dev/null || true' EXIT

/usr/bin/python3 - "$version" "$daemon" <<'PY'
from http.client import HTTPConnection, HTTPException
import json
import os
from pathlib import Path
import stat
import sys
import time


def request(path, token=None):
    connection = HTTPConnection('127.0.0.1', 6174, timeout=1)
    headers = {'Authorization': 'Bearer ' + token} if token else {}
    try:
        connection.request('GET', path, headers=headers)
        response = connection.getresponse()
        return response.status, json.loads(response.read(65_536))
    finally:
        connection.close()


expected, pid = sys.argv[1], int(sys.argv[2])
deadline = time.monotonic() + 20
while time.monotonic() < deadline:
    try:
        os.kill(pid, 0)
        if request('/health') == (200, {'status': 'ok'}):
            break
    except (OSError, HTTPException):
        time.sleep(0.1)
else:
    raise SystemExit('The release did not become healthy in the isolated network')

version = json.loads(Path('version.json').read_text())
assert version['version'] == expected and version['backend'] == 'native'
assert request('/v1/status')[0] == 401
token_file = Path('store/api-token')
token_info = token_file.lstat()
assert stat.S_ISREG(token_info.st_mode) and stat.S_IMODE(token_info.st_mode) == 0o600
assert token_info.st_uid == os.getuid()
token = token_file.read_text().strip()
code, daemon = request('/v1/status', token)
assert code == 200 and daemon['state'] == 'ready' and daemon['pid'] == pid
assert daemon['version'] == version
assert Path(daemon['dataDir']).resolve() == Path('store').resolve()
assert request('/v1/accounts', token) == (200, {'items': []})

def listeners(path):
    rows = (line.split() for line in Path(path).read_text().splitlines()[1:])
    return [row[1] for row in rows if row[3] == '0A']

assert listeners('/proc/net/tcp') == ['0100007F:181E']
assert listeners('/proc/net/tcp6') == []
print(json.dumps({'version': expected, 'backend': version['backend'], 'target': version['target'],
                  'apiVersion': version['apiVersion'], 'loopback': '127.0.0.1:6174',
                  'anonymousStatus': 401, 'isolatedAccounts': 0, 'tokenMode': '0600'}))
PY
