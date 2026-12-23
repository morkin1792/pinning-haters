#!/usr/bin/env bash
# Real handshakes by Rust clients that trust only the public root list compiled into their library
# (tls/rust_roots.cpp): refused before the swap, accepted after it. Needs cargo, which fetches the
# crates pinned in Cargo.lock on the first run.
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
jni=$here/../../module/jni
out=$here/build
command -v cargo >/dev/null || { echo "test_rust_roots: no cargo, skipped (docs/testing.md)"; exit 0; }
mkdir -p "$out"
(cd "$here" && cargo build --release --locked --quiet --target-dir "$out/target")
for ca in proxy other; do
    openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -days 3650 -subj "/O=Test/CN=$ca CA" \
        -keyout "$out/$ca.key" -out "$out/$ca.pem" 2>/dev/null
done
openssl req -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -subj "/CN=wanted.test" \
    -keyout "$out/leaf.key" -out "$out/leaf.csr" 2>/dev/null
openssl x509 -req -in "$out/leaf.csr" -CA "$out/proxy.pem" -CAkey "$out/proxy.key" -days 300 -set_serial 2 \
    -extfile <(echo "subjectAltName=DNS:wanted.test") -out "$out/leaf.pem" 2>/dev/null
openssl s_server -accept 127.0.0.1:0 -cert "$out/leaf.pem" -key "$out/leaf.key" -www >"$out/server.log" 2>&1 &
trap 'kill %1' EXIT
for _ in $(seq 50); do
    port=$(sed -n 's/^ACCEPT .*:\([0-9]*\)$/\1/p' "$out/server.log") && [ -n "$port" ] && break
    sleep 0.1
done
"${CXX:-c++}" -std=c++20 -Wall -Wextra -g -fsanitize=address,undefined -I"$jni" -o "$out/rust_roots" "$here/rust_roots.cpp" \
    "$jni/tls/rust_roots.cpp" "$jni/tls/chain_swap.cpp" "$jni/got/got_hook.cpp" -lcrypto
lib=$out/target/release/librust_roots_fixture.so
"$out/rust_roots" "$port" "$lib" refused
"$out/rust_roots" "$port" "$lib" refused "$out/other.pem"
"$out/rust_roots" "$port" "$lib" accepted "$out/proxy.pem"
"$out/rust_roots" "$port" "$lib" accepted "$out/other.pem" "$out/proxy.pem"
