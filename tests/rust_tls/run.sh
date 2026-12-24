#!/usr/bin/env bash
# Real handshakes by clients of four rustls releases that do not accept the proxy
# (tls/rust_verifier.cpp): refused before the swap, accepted after it, and many at once. The code under
# test is arm64: it runs here on an arm64 machine, else on the phone ANDROID_SERIAL names (as the shell
# user, no root), built with ANDROID_NDK_HOME. Needs cargo, which fetches the crates pinned in
# Cargo.lock on the first run.
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
jni=$here/../../module/jni
out=$here/build
skip() { echo "test_rust_tls: $*, skipped (docs/testing.md)"; exit 0; }
command -v cargo >/dev/null || skip "no cargo"
phone=
target=$(rustc -vV | sed -n 's/^host: //p')
if [ "$(uname -sm)" != "Linux aarch64" ]; then
    [ -n "${ANDROID_SERIAL:-}" ] && [ -d "${ANDROID_NDK_HOME:-/nonexistent}" ] || skip "not an arm64 machine, no ANDROID_SERIAL and ANDROID_NDK_HOME"
    phone=/data/local/tmp/ph-rust-tls
    target=aarch64-linux-android
    bin=$(echo "$ANDROID_NDK_HOME"/toolchains/llvm/prebuilt/*/bin)
    CXX="$bin/aarch64-linux-android30-clang++ -static-libstdc++"
    export CC_aarch64_linux_android=$bin/aarch64-linux-android30-clang AR_aarch64_linux_android=$bin/llvm-ar
    export CARGO_TARGET_AARCH64_LINUX_ANDROID_LINKER=$CC_aarch64_linux_android
    adb shell mkdir -p $phone
    trap 'adb shell rm -rf $phone' EXIT
fi
mkdir -p "$out/files"
for name in real proxy; do
    openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -days 3650 -subj "/O=Test/CN=$name CA" \
        -keyout "$out/$name-ca.key" -out "$out/$name-ca.pem" 2>/dev/null
    openssl req -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -subj "/CN=wanted.test" \
        -keyout "$out/$name.key" -out "$out/$name.csr" 2>/dev/null
    openssl x509 -req -in "$out/$name.csr" -CA "$out/$name-ca.pem" -CAkey "$out/$name-ca.key" -days 300 -set_serial 2 \
        -extfile <(echo "subjectAltName=DNS:wanted.test") -outform DER -out "$out/files/$name.der" 2>/dev/null
    openssl x509 -in "$out/$name-ca.pem" -outform DER -out "$out/files/${name}_ca.der"
    openssl pkcs8 -topk8 -nocrypt -in "$out/$name.key" -outform DER -out "$out/files/$name.key"
done
# shellcheck disable=SC2086  # CXX holds options too
${CXX:-c++} -std=c++20 -O2 -g -Wall -Wextra -Wl,-z,now -I"$jni" -o "$out/rust_tls" "$here/rust_tls.cpp" \
    "$jni/tls/rust_verifier.cpp" "$jni/tls/chain_swap.cpp" "$jni/got/got_hook.cpp" -ldl
# The ways apps are usually built: fast, and small with everything optimised as one.
for profile in "3 false 16 unwind" "z true 1 abort"; do
    read -r level lto units panic <<<"$profile"
    (cd "$here" && CARGO_PROFILE_RELEASE_OPT_LEVEL=$level CARGO_PROFILE_RELEASE_LTO=$lto CARGO_PROFILE_RELEASE_PANIC=$panic \
        CARGO_PROFILE_RELEASE_CODEGEN_UNITS=$units cargo build --release --locked --quiet --target "$target" --target-dir "$out/target-$level")
    lib=$out/librust_tls_$level.so
    cp "$out/target-$level/$target/release/librust_tls_fixture.so" "$lib"
    if [ -n "$phone" ]; then
        adb push "$out/rust_tls" "$lib" "$out/files" $phone/ >/dev/null
        adb shell "chmod 755 $phone/rust_tls && $phone/rust_tls $phone/$(basename "$lib") $phone/files"
    else
        "$out/rust_tls" "$lib" "$out/files"
    fi
done
