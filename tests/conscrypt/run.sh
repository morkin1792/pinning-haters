#!/usr/bin/env bash
# tls/conscrypt_chain.cpp against real Conscrypt builds on the host's Java VM: a TLS handshake whose
# session must show the chain real_chain_for returns. Arguments: conscrypt-openjdk-uber-*.jar files.
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
jni=$here/../../module/jni
jdk=$(dirname "$(dirname "$(readlink -f "$(command -v javac)")")")
out=$here/build
rm -rf "$out" && mkdir -p "$out/main"
[ $# -gt 0 ] || { echo "test_conscrypt: no jar given, skipped (docs/testing.md)"; exit 0; }
javac -d "$out/main" "$here/Main.java"
"${CXX:-c++}" -std=c++20 -Wall -Wextra -g -shared -fPIC -I"$jni" -I"$jdk/include" -I"$jdk/include/linux" \
    -o "$out/libcheck.so" "$here/native.cpp" "$jni/tls/conscrypt_chain.cpp" "$jni/tls/jni_table.cpp" \
    "$jni/tls/chain_swap.cpp" "$jni/got/got_hook.cpp"
for name in served.test other.test; do
    keytool -genkeypair -alias "$name" -keyalg EC -dname "CN=$name" -ext "san=dns:$name" -validity 3650 \
        -storetype PKCS12 -keystore "$out/server.p12" -storepass changeit 2>/dev/null
done
for jar in "$@"; do
    version=$(basename "$jar" .jar)
    python3 -I "$here/prepare.py" "$jar" "$out/$version"
    # The verifier rejects code after the `return` that prepare.py puts in front of a method.
    # -Xcheck:jni has much to say about Conscrypt's own code; only this one method matters here.
    java -Xcheck:jni --enable-native-access=ALL-UNNAMED --add-opens java.base/java.net=ALL-UNNAMED \
        -XX:+UnlockDiagnosticVMOptions -XX:-BytecodeVerificationRemote -Djava.library.path="$out/$version" \
        -cp "$out/main:$out/$version/classes.jar" Main "$out/libcheck.so" "$out/$version" "$out/server.p12" \
        >"$out/log" 2>&1 && ! grep -A1 "WARNING in native\|FATAL ERROR" "$out/log" | grep "SSL_get0_peer_certificates" \
        || { grep -v "^\s" "$out/log" | tail -20; echo "test_conscrypt: $version FAILED, see $out/log"; exit 1; }
    echo "test_conscrypt: $version ok"
done
