#!/usr/bin/env bash
# The JNI half of tls/http_engine.cpp on the host's Java VM, against stand-ins for both layouts of
# Cronet's X509Util and with neither present. -Xcheck:jni reports misuse as "WARNING in native method".
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
jni=$here/../../module/jni
jdk=$(dirname "$(dirname "$(readlink -f "$(command -v javac)")")")
out=$here/build
rm -rf "$out" && mkdir -p "$out"/{main,classic,current}
javac -d "$out/main" "$here/Main.java"
for layout in classic current; do
    find "$here/$layout" -name '*.java' -exec javac -d "$out/$layout" {} +
done
"${CXX:-c++}" -std=c++20 -Wall -Wextra -g -shared -fPIC -I"$jni" -I"$jdk/include" -I"$jdk/include/linux" \
    -o "$out/libcheck.so" "$here/native.cpp" "$jni/tls/http_engine.cpp" "$jni/tls/jni_table.cpp" "$jni/got/got_hook.cpp"
check() {
    java -Xcheck:jni -cp "$1" Main "$out/libcheck.so" "$2" 2>&1 | tee "$out/log"
    ! grep -E "WARNING in native|FATAL ERROR" "$out/log"
}
check "$out/main:$out/classic" android.net.connectivity.org.chromium.net.X509Util
check "$out/main:$out/current" android.net.http.internal.org.chromium.net.X509Util
check "$out/main" none
echo "test_http_engine: JNI part ok on both layouts"
