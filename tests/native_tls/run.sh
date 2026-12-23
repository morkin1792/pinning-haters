#!/usr/bin/env bash
# Real handshakes against real builds of the TLS libraries apps ship. mbedTLS and wolfSSL rows
# (tls/bundled_tls.cpp): refused without the hooks, accepted with them. OpenSSL (tls/bundled_chain.cpp):
# the session carries the real chain after the swap. WebView (tls/webview_cert.cpp): no handshake, only
# which parsed certificates are replaced. Arguments: install prefixes, e.g. /usr.
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
jni=$here/../../module/jni
out=$here/build
rm -rf "$out" && mkdir -p "$out"
for name in served other; do
    openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -days 3650 -subj "/CN=$name.test" \
        -addext "subjectAltName=DNS:$name.test" -keyout "$out/$name.key" -out "$out/$name.pem" 2>/dev/null
done
openssl s_server -accept 127.0.0.1:0 -cert "$out/served.pem" -key "$out/served.key" -www >"$out/server.log" 2>&1 &
trap 'kill %1' EXIT
for _ in $(seq 50); do
    port=$(sed -n 's/^ACCEPT .*:\([0-9]*\)$/\1/p' "$out/server.log") && [ -n "$port" ] && break
    sleep 0.1
done
ran=0
for prefix in "$@"; do
    for lib in mbedtls wolfssl openssl webview; do
        [ -f "$prefix/include/${lib/webview/openssl}/ssl.h" ] || continue
        code="$jni/tls/bundled_tls.cpp"
        case $lib in
            mbedtls) libs="-lmbedtls -lmbedx509 -lmbedcrypto" ;;
            wolfssl) libs="-lwolfssl" ;;
            openssl)
                code="$jni/tls/bundled_chain.cpp $jni/tls/chain_swap.cpp -fsanitize=address,undefined"
                libs="-lssl -lcrypto"
                ;;
            webview)
                code="$jni/tls/webview_cert.cpp $jni/tls/chain_swap.cpp -fsanitize=address,undefined"
                libs="-lcrypto"
                ;;
        esac
        # shellcheck disable=SC2086
        "${CXX:-c++}" -std=c++20 -Wall -Wextra -g -Wl,-z,now -I"$jni" -I"$prefix/include" -L"$prefix/lib" \
            -Wl,-rpath,"$prefix/lib" -o "$out/$lib" "$here/$lib.cpp" $code \
            "$jni/got/got_hook.cpp" $libs
        # Imports bound at load, as bionic binds them.
        LD_BIND_NOW=1 "$out/$lib" "$port" "$out/other.pem"
        ran=1
    done
done
[ "$ran" = 1 ] || echo "test_native_tls: no TLS library with headers found, skipped (docs/testing.md)"
