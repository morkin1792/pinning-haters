#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-3.0-or-later
# Builds and signs app-debug.apk without Gradle: aapt2 + javac + d8 + zipalign + apksigner.
# Needs: javac, keytool, $BUILD_TOOLS (a build-tools dir with aapt2/d8/zipalign/apksigner),
# $ANDROID_JAR (platforms/android-34/android.jar), and the three runtime jars in $JARS_DIR
# (okhttp-4.12.0.jar, okio-jvm-3.6.0.jar, kotlin-stdlib-1.8.21.jar) plus the Cronet set that
# tools/fetch_testapp_deps.sh unpacks there. MINIFY=1 runs R8 over the
# libraries (minify.pro) so their class names are gone, as in a release build.
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
: "${BUILD_TOOLS:?set BUILD_TOOLS}" "${ANDROID_JAR:?set ANDROID_JAR}" "${JARS_DIR:?set JARS_DIR}"
host=$(sed -n 's/^testHost=//p' "$here/gradle.properties")
pins=$(sed -n 's/^testPins=//p' "$here/gradle.properties")
plain=$(sed -n 's/^testHostPlain=//p' "$here/gradle.properties")
out="$here/build-manual"; rm -rf "$out"; mkdir -p "$out/gen/dev/pinninghaters/testapp" "$out/classes" "$out/res"
src="$here/app/src/main"

cat > "$out/gen/dev/pinninghaters/testapp/BuildConfig.java" <<JAVA
package dev.pinninghaters.testapp;
public final class BuildConfig { public static final String TEST_HOST = "$host"; public static final String TEST_PINS = "$pins"; public static final String TEST_HOST_PLAIN = "$plain"; }
JAVA

"$BUILD_TOOLS/aapt2" compile --dir "$src/res" -o "$out/res.zip"
"$BUILD_TOOLS/aapt2" link -o "$out/base.apk" -I "$ANDROID_JAR" --manifest "$src/AndroidManifest.xml" \
    --java "$out/gen" --min-sdk-version 30 --target-sdk-version 34 --version-code 1 --version-name 0.1 "$out/res.zip"

# Embedded Cronet for the cronet_pins check: its three jars, the two libraries they need at run time,
# and libcronet (tools/fetch_testapp_deps.sh unpacks all of it from the AARs).
cronet=("$JARS_DIR"/cronet-api-*.jar "$JARS_DIR"/cronet-common-*.jar "$JARS_DIR"/cronet-embedded-*.jar
        "$JARS_DIR/protobuf-javalite-3.22.3.jar" "$JARS_DIR/androidx-core-1.10.1.jar")
conscrypt="$JARS_DIR/conscrypt-android-2.5.2.jar"  # the bundled_conscrypt checks
cp="$ANDROID_JAR:$JARS_DIR/okhttp-4.12.0.jar:$JARS_DIR/okio-jvm-3.6.0.jar:$JARS_DIR/kotlin-stdlib-1.8.21.jar:$conscrypt:$(IFS=:; echo "${cronet[*]}")"
find "$src/java" "$out/gen" -name '*.java' -print0 | xargs -0 javac --release 17 -g -nowarn -cp "$cp" -d "$out/classes"
mapfile -d '' classes < <(find "$out/classes" -name '*.class' -print0)
jars=("$JARS_DIR/okhttp-4.12.0.jar" "$JARS_DIR/okio-jvm-3.6.0.jar" "$JARS_DIR/kotlin-stdlib-1.8.21.jar" "$conscrypt" "${cronet[@]}")
if [ -n "${MINIFY:-}" ]; then
    # A minified build: okhttp3.CertificatePinner loses its name, which is what the string-anchored
    # pinner target exists for. R8 ships inside build-tools' d8.jar.
    java -cp "$BUILD_TOOLS/lib/d8.jar" com.android.tools.r8.R8 --release --min-api 30 --lib "$ANDROID_JAR" \
        --pg-conf "$here/minify.pro" --output "$out" "${classes[@]}" "${jars[@]}"
else
    "$BUILD_TOOLS/d8" --release --min-api 30 --lib "$ANDROID_JAR" --output "$out" "${classes[@]}" "${jars[@]}"
fi

# JNI helper for the executable-bytes check (needs the NDK; the APK still builds without it).
ndk=${ANDROID_NDK_HOME:-${ANDROID_NDK_ROOT:-}}
mkdir -p "$out/lib/arm64-v8a"
cp "$JARS_DIR"/aar-jni/arm64-v8a/*.so "$out/lib/arm64-v8a/"
if [ -d "$ndk" ]; then
    mkdir -p "$out/lib/arm64-v8a"
    "$ndk"/toolchains/llvm/prebuilt/*/bin/clang --target=aarch64-linux-android30 -shared -fPIC -O2 -Wall \
        -o "$out/lib/arm64-v8a/libintegrity.so" "$src/cpp/integrity.c" -lz
fi
# A statically linked OpenSSL for the static_openssl check: libssl.a and libcrypto.a whole-archived
# into one library with -Bsymbolic, so its chain check is a direct call (no GOT edge) and only the
# SSL_METHOD table swap reaches it. OPENSSL_DIR is an OpenSSL 3.x source tree built with
# `./Configure android-arm64 -D__ANDROID_API__=30 shared no-tests no-engine no-dso && make build_libs`.
if [ -n "$ndk" ] && [ -n "${OPENSSL_DIR:-}" ] && [ -f "$OPENSSL_DIR/libssl.a" ]; then
    mkdir -p "$out/lib/arm64-v8a"
    "$ndk"/toolchains/llvm/prebuilt/*/bin/clang --target=aarch64-linux-android30 -shared -fPIC -O2 -Wall \
        -I"$OPENSSL_DIR/include" -o "$out/lib/arm64-v8a/libtestossl.so" "$src/cpp/static_openssl.c" \
        -DPINNED_CONNECT=Java_dev_pinninghaters_testapp_StaticOpenSslCheck_pinned "$src/cpp/dynamic_openssl.c" \
        -Wl,--whole-archive "$OPENSSL_DIR/libssl.a" "$OPENSSL_DIR/libcrypto.a" -Wl,--no-whole-archive -Wl,-Bsymbolic -lz
fi
# The same tree's shared libraries (present when OpenSSL was configured `shared`) for the
# dynamic_openssl check: libtestdyn.so imports everything from the bundled libssl.so/libcrypto.so.
if [ -n "$ndk" ] && [ -n "${OPENSSL_DIR:-}" ] && [ -f "$OPENSSL_DIR/libssl.so" ]; then
    cp "$OPENSSL_DIR/libssl.so" "$OPENSSL_DIR/libcrypto.so" "$out/lib/arm64-v8a/"
    "$ndk"/toolchains/llvm/prebuilt/*/bin/clang --target=aarch64-linux-android30 -shared -fPIC -O2 -Wall \
        -I"$OPENSSL_DIR/include" -o "$out/lib/arm64-v8a/libtestdyn.so" "$src/cpp/dynamic_openssl.c" \
        -L"$OPENSSL_DIR" -lssl -lcrypto
fi
# An mbedTLS linked in with all its functions hidden, for the static_mbedtls check. MBEDTLS_DIR is an
# install prefix with its headers and static libraries (tools/fetch_testapp_deps.sh --mbedtls).
if [ -n "$ndk" ] && [ -n "${MBEDTLS_DIR:-}" ]; then
    "$ndk"/toolchains/llvm/prebuilt/*/bin/clang --target=aarch64-linux-android30 -shared -fPIC -O2 -Wall \
        -I"$MBEDTLS_DIR/include" -o "$out/lib/arm64-v8a/libtestmbedtls.so" "$src/cpp/static_mbedtls.c" \
        -Wl,--start-group "$MBEDTLS_DIR"/lib/*.a -Wl,--end-group -Wl,--exclude-libs,ALL
fi
# The Rust clients of tests/rust_roots for the rust_roots check. Needs cargo with the Android target
# (rustup target add aarch64-linux-android).
if [ -d "$ndk" ] && command -v cargo >/dev/null && [ -d "$(rustc --print target-libdir --target aarch64-linux-android)" ]; then
    bin=$(echo "$ndk"/toolchains/llvm/prebuilt/*/bin)
    (cd "$here/../rust_roots" &&
        CC_aarch64_linux_android="$bin/aarch64-linux-android30-clang" AR_aarch64_linux_android="$bin/llvm-ar" \
        CARGO_TARGET_AARCH64_LINUX_ANDROID_LINKER="$bin/aarch64-linux-android30-clang" \
        cargo build --release --locked --quiet --target aarch64-linux-android --target-dir build/target)
    cp "$here/../rust_roots/build/target/aarch64-linux-android/release/librust_roots_fixture.so" "$out/lib/arm64-v8a/"
    "$bin/clang" --target=aarch64-linux-android30 -shared -fPIC -O2 -Wall -o "$out/lib/arm64-v8a/libtestrust.so" \
        "$src/cpp/rust_client.c" -L"$out/lib/arm64-v8a" -lrust_roots_fixture
fi
# The Go client of tests/go_tls for the go_pins check.
if [ -d "$ndk" ] && command -v go >/dev/null; then
    bin=$(echo "$ndk"/toolchains/llvm/prebuilt/*/bin)
    (cd "$here/../go_tls/fixture" &&
        CC="$bin/aarch64-linux-android30-clang" CGO_ENABLED=1 GOOS=android GOARCH=arm64 \
        go build -buildmode=c-shared -ldflags="-s -w" -trimpath -o "$out/lib/arm64-v8a/libgo_tls_fixture.so" .)
    rm "$out/lib/arm64-v8a/libgo_tls_fixture.h"
    "$bin/clang" --target=aarch64-linux-android30 -shared -fPIC -O2 -Wall -o "$out/lib/arm64-v8a/libtestgo.so" \
        "$src/cpp/go_client.c" -L"$out/lib/arm64-v8a" -lgo_tls_fixture
fi

(cd "$out" && python3 - <<'PY'
import os, zipfile
with zipfile.ZipFile("base.apk", "a", zipfile.ZIP_DEFLATED) as z:
    z.write("classes.dex", "classes.dex")
    for name in sorted(os.listdir("lib/arm64-v8a")) if os.path.isdir("lib/arm64-v8a") else []:
        z.write("lib/arm64-v8a/" + name, "lib/arm64-v8a/" + name)
PY
)
"$BUILD_TOOLS/zipalign" -f -p 4 "$out/base.apk" "$out/aligned.apk"
# One keystore per checkout, kept outside the build dir so reinstalls keep matching signatures.
ks="$here/debug.keystore"
[ -f "$ks" ] || keytool -genkeypair -keystore "$ks" -storepass android -keypass android -alias debug -keyalg RSA \
    -keysize 2048 -validity 3650 -dname "CN=pinning-haters test" >/dev/null 2>&1
"$BUILD_TOOLS/apksigner" sign --ks "$ks" --ks-pass pass:android --key-pass pass:android --ks-key-alias debug \
    --out "$out/app-debug.apk" "$out/aligned.apk"
ls -la "$out/app-debug.apk"
