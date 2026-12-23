#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-3.0-or-later
# Fetches what tests/test-app/build_manual.sh needs besides the SDK: the runtime jars from Maven
# Central and (with --openssl) an OpenSSL (static archives and shared libraries) for the static_openssl and dynamic_openssl checks, built with the NDK.
# Used by CI and by hand.
#
#   tools/fetch_testapp_deps.sh <out-dir> [--openssl <version>]
#
# Afterwards: JARS_DIR=<out-dir>  OPENSSL_DIR=<out-dir>/openssl-<version>  (needs ANDROID_NDK_HOME).
set -euo pipefail
out=${1:?output directory}
mkdir -p "$out"
maven=https://repo1.maven.org/maven2
fetch() { [ -s "$out/$2" ] || curl -fsSL --retry 3 -o "$out/$2" "$maven/$1"; }

fetch com/squareup/okhttp3/okhttp/4.12.0/okhttp-4.12.0.jar okhttp-4.12.0.jar
fetch com/squareup/okio/okio-jvm/3.6.0/okio-jvm-3.6.0.jar okio-jvm-3.6.0.jar
fetch org/jetbrains/kotlin/kotlin-stdlib/1.8.21/kotlin-stdlib-1.8.21.jar kotlin-stdlib-1.8.21.jar
fetch com/google/protobuf/protobuf-javalite/3.22.3/protobuf-javalite-3.22.3.jar protobuf-javalite-3.22.3.jar
fetch org/conscrypt/conscrypt-android/2.5.2/conscrypt-android-2.5.2.aar conscrypt-android-2.5.2.aar

# Embedded Cronet for the cronet_pins check: AARs from Google's Maven, unpacked, with Conscrypt's, to
# plain jars plus their libraries in aar-jni. androidx.core is there for the one class Cronet's Java side needs at run time.
google=https://dl.google.com/dl/android/maven2
cronet=119.6045.31
aar() { [ -s "$out/$2" ] || curl -fsSL --retry 3 -o "$out/$2" "$google/$1"; }
aar org/chromium/net/cronet-api/$cronet/cronet-api-$cronet.aar cronet-api-$cronet.aar
aar org/chromium/net/cronet-common/$cronet/cronet-common-$cronet.aar cronet-common-$cronet.aar
aar org/chromium/net/cronet-embedded/$cronet/cronet-embedded-$cronet.aar cronet-embedded-$cronet.aar
aar androidx/core/core/1.10.1/core-1.10.1.aar androidx-core-1.10.1.aar
python3 - "$out" <<'UNPACK'
import os, sys, zipfile
out = sys.argv[1]
for name in sorted(os.listdir(out)):
    if not name.endswith(".aar") or not name.startswith(("cronet-", "androidx-core-", "conscrypt-android-")):
        continue
    with zipfile.ZipFile(os.path.join(out, name)) as aar:
        with open(os.path.join(out, name[:-4] + ".jar"), "wb") as jar:
            jar.write(aar.read("classes.jar"))
        for entry in aar.namelist():
            if entry.startswith("jni/arm64-v8a/") and entry.endswith(".so"):
                os.makedirs(os.path.join(out, "aar-jni/arm64-v8a"), exist_ok=True)
                with open(os.path.join(out, "aar-jni/arm64-v8a", os.path.basename(entry)), "wb") as so:
                    so.write(aar.read(entry))
UNPACK

if [ "${2:-}" = --openssl ]; then
    v=${3:?OpenSSL version}
    ndk=${ANDROID_NDK_HOME:?set ANDROID_NDK_HOME}
    src="$out/openssl-$v"
    if [ ! -f "$src/libssl.a" ] || [ ! -f "$src/libssl.so" ]; then
        [ -d "$src" ] || curl -fsSL --retry 3 "https://github.com/openssl/openssl/releases/download/openssl-$v/openssl-$v.tar.gz" | tar xz -C "$out"
        # The NDK's clang must come first: Configure picks up whatever "clang" is on PATH.
        # A tree left by an earlier static-only build is reconfigured from clean.
        (cd "$src" && { [ ! -f Makefile ] || make distclean >/dev/null 2>&1 || true; } &&
            PATH="$ndk/toolchains/llvm/prebuilt/linux-x86_64/bin:$PATH" ANDROID_NDK_ROOT="$ndk" \
            ./Configure android-arm64 -D__ANDROID_API__=30 shared no-tests no-engine no-dso >/dev/null &&
            PATH="$ndk/toolchains/llvm/prebuilt/linux-x86_64/bin:$PATH" ANDROID_NDK_ROOT="$ndk" make -j"$(nproc)" build_libs >/dev/null)
    fi
    ls -la "$src/libssl.a" "$src/libcrypto.a" "$src/libssl.so" "$src/libcrypto.so"
fi
ls -la "$out"
