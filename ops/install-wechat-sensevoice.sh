#!/usr/bin/env bash
set -Eeuo pipefail
umask 077

test "$(id -u)" = 0
test "$(uname -m)" = x86_64
if (( $# != 3 )); then
    printf '%s\n' 'Usage: bash install-wechat-sensevoice.sh <pinned sherpa-onnx archive> <model.int8.onnx> <tokens.txt>' >&2
    exit 2
fi

archive=$(realpath -e -- "$1")
model=$(realpath -e -- "$2")
tokens=$(realpath -e -- "$3")
name=sherpa-onnx-v2.0.3-linux-x64-shared-no-tts
archive_sha=c16987540bc90cd10bab271023b2dcfb0864892b5af74cb1c9a9c7f1c4efe3af
binary_sha=f165be24dd65c18532ead76e3368c53da30bdb94965ef886e87ed3ad2a6b663f
library_sha=4b3607aebd1784b26b6f9b20e4bd974c7ab8287043e4d095cb7d2cb40b5e566e
model_sha=c71f0ce00bec95b07744e116345e33d8cbbe08cef896382cf907bf4b51a2cd51
tokens_sha=f449eb28dc567533d7fa59be34e2abca8784f771850c78a47fb731a31429a1dc
runtime=/opt/mcp-hub/media-runtime
target=$runtime/sensevoice-2024-07-17-sherpa-2.0.3

installed() {
    printf '%s  %s\n' "$binary_sha" "$1/bin/sherpa-onnx-offline" "$library_sha" "$1/lib/libonnxruntime.so" \
        "$model_sha" "$1/model.int8.onnx" "$tokens_sha" "$1/tokens.txt" | sha256sum -c --status
}

printf '%s  %s\n' "$archive_sha" "$archive" "$model_sha" "$model" "$tokens_sha" "$tokens" | sha256sum -c --status
if test -d "$target" && installed "$target"; then
    printf 'Verified pinned SenseVoice runtime at %s\n' "$target"
    exit 0
fi
test ! -e "$target"
install -d -m 0755 "$runtime"
stage=$(mktemp -d "$runtime/.sensevoice-install.XXXXXXXX")
case "$stage" in "$runtime"/.sensevoice-install.*) ;; *) exit 2 ;; esac
trap 'rm -rf -- "$stage"' EXIT

tar -xjf "$archive" --no-same-owner --no-same-permissions --strip-components=1 -C "$stage" \
    "$name/bin/sherpa-onnx-offline" "$name/lib/libonnxruntime.so"
install -m 0640 "$model" "$stage/model.int8.onnx"
install -m 0640 "$tokens" "$stage/tokens.txt"
chown -R root:mcp-hub "$stage"
chmod 0750 "$stage" "$stage/bin" "$stage/lib" "$stage/bin/sherpa-onnx-offline"
chmod 0640 "$stage/lib/libonnxruntime.so"
installed "$stage"
mv --no-clobber -T -- "$stage" "$target"
test ! -e "$stage"
printf 'Installed pinned SenseVoice runtime at %s\n' "$target"
