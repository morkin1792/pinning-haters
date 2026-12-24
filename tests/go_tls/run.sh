#!/usr/bin/env bash
# Real handshakes by Go clients that do not accept the proxy (tls/go_tls.cpp): refused before the swap,
# accepted after it, and many at once with Go's garbage collector running. The code under test is arm64: it
# runs here on an arm64 machine, else on the phone ANDROID_SERIAL names (as the shell user, no root),
# built with ANDROID_NDK_HOME.
# Usage: run.sh [Go release...], default the installed one. Others are fetched by Go itself.
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
jni=$here/../../module/jni
out=$here/build
skip() { echo "test_go_tls: $*, skipped (docs/testing.md)"; exit 0; }
command -v go >/dev/null || skip "no go"
phone=
if [ "$(uname -sm)" != "Linux aarch64" ]; then
    [ -n "${ANDROID_SERIAL:-}" ] && [ -d "${ANDROID_NDK_HOME:-/nonexistent}" ] || skip "not an arm64 machine, no ANDROID_SERIAL and ANDROID_NDK_HOME"
    phone=/data/local/tmp/ph-go-tls
    CC=$(echo "$ANDROID_NDK_HOME"/toolchains/llvm/prebuilt/*/bin/aarch64-linux-android30-clang)
    CXX="$CC++ -static-libstdc++"
    export CC GOOS=android GOARCH=arm64
    adb shell mkdir -p $phone
    trap 'adb shell rm -rf $phone' EXIT
fi
mkdir -p "$out"
${CXX:-c++} -std=c++20 -O2 -g -Wall -Wextra -Wl,-z,now -I"$jni" -o "$out/go_tls" "$here/go_tls.cpp" \
    "$jni/tls/go_tls.cpp" "$jni/tls/chain_swap.cpp" "$jni/got/got_hook.cpp" -ldl
for release in "${@:-local}"; do
    lib=$out/libgo_fixture_$release.so
    (cd "$here/fixture" && GOTOOLCHAIN=${release/#[0-9]/go${release:0:1}} CGO_ENABLED=1 go build -buildmode=c-shared -ldflags="-s -w" -trimpath -o "$lib" .)
    if [ -n "$phone" ]; then
        adb push "$out/go_tls" "$lib" $phone/ >/dev/null
        adb shell "chmod 755 $phone/go_tls && $phone/go_tls $phone/$(basename "$lib")"
    else
        "$out/go_tls" "$lib"
    fi
done
