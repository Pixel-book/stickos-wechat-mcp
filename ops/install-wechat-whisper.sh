#!/usr/bin/env bash
set -Eeuo pipefail
umask 077

test "$(id -u)" = 0
if (( $# != 2 )); then
    printf '%s\n' 'Usage: bash install-wechat-whisper.sh <pinned whisper.cpp archive> <ggml-tiny-q5_1.bin>' >&2
    exit 2
fi
archive=$(realpath -- "$1")
model=$(realpath -- "$2")
commit=2eeeba56e9edd762b4b38467bab96c2517163158
source_sha=089b898aa83b24a8321e0fd554eeb0967fb03dd687e27f6374c72d3363b5b429
model_sha=818710568da3ca15689e31a743197b520007872ff9576237bda97bd1b469c3d7
runtime=/opt/mcp-hub/media-runtime
target=$runtime/whisper-v1.8.3
printf '%s  %s\n%s  %s\n' "$source_sha" "$archive" "$model_sha" "$model" | sha256sum -c --status
if test -x "$target/whisper-cli" && test "$(cat "$target/source-commit")" = "$commit"; then
    printf '%s  %s\n' "$model_sha" "$target/ggml-tiny-q5_1.bin" | sha256sum -c
    exit 0
fi
test ! -e "$target"
work=$(mktemp -d /var/lib/stickos-whisper-build.XXXXXXXX)
case "$work" in /var/lib/stickos-whisper-build.*) ;; *) exit 2 ;; esac
publish=
cleanup() {
    rm -rf -- "$work"
    if test -n "$publish"; then rm -rf -- "$publish"; fi
}
trap cleanup EXIT
chmod 0755 "$work"
install -d -m 0755 "$work/source"
install -d -m 0750 -o mcp-hub -g mcp-hub "$work/build"
tar -xzf "$archive" --no-same-owner --strip-components=1 -C "$work/source"
chown -R mcp-hub:mcp-hub "$work/source"

if ! systemd-run --quiet --collect --wait --pipe --service-type=exec --uid=mcp-hub --gid=mcp-hub \
    --property=PrivateNetwork=yes --property=NoNewPrivileges=yes --property=ProtectHome=yes --property=PrivateTmp=yes \
    --property=ProtectSystem=strict --property="ReadWritePaths=$work/build $work/source" --property=Nice=10 --property=CPUQuota=120% \
    --property="InaccessiblePaths=-/var/lib/mcp-hub -/run/credentials/mcp-hub.service" \
    --property=MemoryMax=2G --property=MemorySwapMax=0 --property=LimitCORE=0 --property=RuntimeMaxSec=420 \
    /bin/bash -c 'cmake -S "$1" -B "$2" -DCMAKE_BUILD_TYPE=Release -DBUILD_SHARED_LIBS=OFF -DGGML_NATIVE=OFF -DGGML_OPENMP=OFF -DWHISPER_CURL=OFF -DWHISPER_BUILD_TESTS=OFF -DWHISPER_BUILD_SERVER=OFF && cmake --build "$2" --parallel 2 --target whisper-cli' \
    bash "$work/source" "$work/build" >"$work/build.log" 2>&1; then
    tail -35 "$work/build.log"
    exit 1
fi
install -d -m 0755 "$runtime"
publish=$(mktemp -d "$runtime/.whisper-v1.8.3.XXXXXXXX")
case "$publish" in "$runtime"/.whisper-v1.8.3.*) ;; *) exit 2 ;; esac
chmod 0755 "$publish"
install -m 0755 "$work/build/bin/whisper-cli" "$publish/whisper-cli"
install -m 0644 "$model" "$publish/ggml-tiny-q5_1.bin"
install -m 0644 "$work/source/LICENSE" "$publish/LICENSE"
printf '%s\n' "$commit" > "$publish/source-commit"
chmod 0644 "$publish/source-commit"
mv --no-clobber -T -- "$publish" "$target"
test ! -e "$publish"
printf 'Installed pinned offline Whisper runtime at %s\n' "$target"
