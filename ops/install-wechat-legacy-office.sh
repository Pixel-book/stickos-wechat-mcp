#!/usr/bin/env bash
set -Eeuo pipefail
umask 027

test "$(id -u)" = 0
if (( $# != 2 )); then
    printf '%s\n' 'Usage: bash install-wechat-legacy-office.sh <python3-olefile.deb> <python3-xlrd.deb>' >&2
    exit 2
fi

olefile=$(realpath -e -- "$1")
xlrd=$(realpath -e -- "$2")
olefile_sha=e7e224b9c246f7cdda31edbae6fbd46fd740383ee5cf78ebd8e325c9c1322c9d
xlrd_sha=8eedefd076d9245596072756be060437c6993255634e6dfb43c03b05465e6fec
runtime=/opt/mcp-hub/media-runtime
target=$runtime/legacy-office-0.46-2.0.1
modules=usr/lib/python3/dist-packages
printf '%s  %s\n' "$olefile_sha" "$olefile" "$xlrd_sha" "$xlrd" | sha256sum -c --status

if test -d "$target"; then
    (cd "$target" && sha256sum -c --status modules.sha256)
    printf 'Verified the installed legacy Office parsers at %s/%s\n' "$target" "$modules"
    exit 0
fi
install -d -m 0755 "$runtime"
stage=$(mktemp -d "$runtime/.legacy-office-install.XXXXXXXX")
case "$stage" in "$runtime"/.legacy-office-install.*) ;; *) exit 2 ;; esac
trap 'rm -rf -- "$stage"' EXIT

dpkg-deb --extract "$olefile" "$stage"
dpkg-deb --extract "$xlrd" "$stage"
test -f "$stage/$modules/olefile/__init__.py"
test -f "$stage/$modules/xlrd/__init__.py"
(cd "$stage" && find "$modules" -type f -print0 | sort -z | xargs -0 sha256sum > modules.sha256)
chown -hR root:mcp-hub "$stage"
find "$stage" -type d -exec chmod 0750 {} +
find "$stage" -type f -exec chmod 0640 {} +
mv --no-clobber -T -- "$stage" "$target"
test ! -e "$stage"
printf 'Installed the legacy Office parsers at %s/%s\n' "$target" "$modules"
