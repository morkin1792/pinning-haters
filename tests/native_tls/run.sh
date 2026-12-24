#!/usr/bin/env bash
# Real handshakes against real builds of the TLS libraries apps ship. mbedTLS and wolfSSL rows
# (tls/bundled_tls.cpp): refused without the hooks, accepted with them; the same rows for a client that is a
# library with either of them linked in and its functions still exported (-exported), and
# tls/mbedtls_static.cpp for one that exports nothing (-hidden). OpenSSL (tls/bundled_chain.cpp):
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
cat >"$out/run.c" <<'EOF_C'
#include <dlfcn.h>
#include <stdio.h>
int main(int argc, char** argv) {
    void* const client = dlopen(argv[1], RTLD_NOW);
    if (!client) return puts(dlerror()), 1;
    return ((int (*)(int, char**))dlsym(client, "client_main"))(argc - 1, argv + 1);
}
EOF_C
"${CC:-cc}" -o "$out/run" "$out/run.c" -ldl
# In the -exported libraries only the hooked functions stay replaceable. Distributions build the .a files
# for programs, and the linker refuses such code in a library when its data could be replaced as well.
echo '{ mbedtls_ssl_setup; mbedtls_ssl_set_verify; wolfSSL_new; wolfSSL_set_verify; wolfSSL_get_verify_result; };' >"$out/hooked"
for prefix in "$@"; do
    # The full path of a library if $prefix has it.
    library() {
        local file
        file=$("${CC:-cc}" -B"$prefix/lib" -print-file-name="$1")
        case $file in "$prefix"/*) echo "$file" ;; esac
    }
    for lib in mbedtls mbedtls-exported mbedtls-hidden wolfssl wolfssl-exported openssl webview; do
        header=${lib%-*}
        [ -f "$prefix/include/${header/webview/openssl}/ssl.h" ] || continue
        code="$jni/tls/bundled_tls.cpp"
        libs="-l$header"
        needs=lib$header.so
        program=("$out/$lib")
        case $lib in
            mbedtls) libs="-lmbedtls -lmbedx509 -lmbedcrypto" ;;
            *-exported | *-hidden)
                needs=lib$header.a
                libs="-Wl,--start-group"
                for name in "$header" mbedx509 mbedcrypto everest p256m tfpsacrypto; do
                    file=$(library "lib$name.a")
                    [ -z "$file" ] || libs+=" $file"
                done
                libs+=" -Wl,--end-group -lm"
                if [ "$lib" = mbedtls-hidden ]; then
                    code="-DHIDDEN $code $jni/tls/mbedtls_static.cpp $jni/tls/chain_swap.cpp"
                else
                    code="-DEXPORTED -shared -fPIC -Wl,--dynamic-list=$out/hooked $code"
                    program=("$out/run" "$out/$lib")
                fi
                ;;
            openssl)
                code="$jni/tls/bundled_chain.cpp $jni/tls/chain_swap.cpp -fsanitize=address,undefined"
                libs="-lssl -lcrypto"
                needs=libssl.so
                ;;
            webview)
                code="$jni/tls/webview_cert.cpp $jni/tls/chain_swap.cpp -fsanitize=address,undefined"
                libs="-lcrypto"
                needs=libcrypto.so
                ;;
        esac
        [ -n "$(library "$needs")" ] || continue
        if [ "$prefix/$lib" = /usr/wolfssl-exported ]; then
            echo "$lib: skipped, a distribution's libwolfssl.a cannot go into a library (thread-local data)"
            continue
        fi
        # shellcheck disable=SC2086
        "${CXX:-c++}" -std=c++20 -Wall -Wextra -g -Wl,-z,now -I"$jni" -I"$prefix/include" -L"$prefix/lib" \
            -Wl,-rpath,"$prefix/lib" -o "$out/$lib" "$here/$header.cpp" $code \
            "$jni/got/got_hook.cpp" $libs
        printf '%s: ' "$lib"
        LD_BIND_NOW=1 "${program[@]}" "$port" "$out/other.pem"  # imports bound at load, as in bionic
        ran=1
    done
done
[ "$ran" = 1 ] || echo "test_native_tls: no TLS library with headers found, skipped (docs/testing.md)"
