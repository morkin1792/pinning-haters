#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-3.0-or-later
# Starts (or stops) a TLS server on the phone that demands a client certificate, for the test app's
# client_cert check: `openssl s_server -Verify 1` on localhost:18443, run from /data/local/tmp.
# Needs adb and OPENSSL_DIR: an OpenSSL tree built `shared` for android-arm64 with `make apps/openssl`
# (tools/fetch_testapp_deps.sh builds the libraries; the program is one more make target).
#   tests/test-app/mtls/serve.sh start|stop
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
# The same phone as the matrix: PH_DEVICE, else ANDROID_SERIAL, else adb's only device.
adb() { command adb ${PH_DEVICE:+-s "$PH_DEVICE"} "$@"; }
dir=/data/local/tmp/ph-mtls
case "${1:-start}" in
stop)
    adb shell "[ -f $dir/pid ] && kill \$(cat $dir/pid) 2>/dev/null; rm -rf $dir"
    ;;
start)
    : "${OPENSSL_DIR:?set OPENSSL_DIR}"
    [ -x "$OPENSSL_DIR/apps/openssl" ] || { echo "build $OPENSSL_DIR/apps/openssl first (make apps/openssl)" >&2; exit 1; }
    adb shell "[ -f $dir/pid ] && kill \$(cat $dir/pid) 2>/dev/null; rm -rf $dir; mkdir -p $dir"
    adb push "$OPENSSL_DIR/apps/openssl" "$OPENSSL_DIR/libssl.so" "$OPENSSL_DIR/libcrypto.so" \
        "$here/server.crt" "$here/server.key" "$dir/" >/dev/null
    adb shell "cd $dir && chmod 755 openssl && (LD_LIBRARY_PATH=$dir nohup ./openssl s_server -4 -accept 18443 \
        -cert server.crt -key server.key -Verify 1 -www >server.log 2>&1 & echo \$! > pid) && sleep 1 && cat pid"
    ;;
*) echo "usage: $0 start|stop" >&2; exit 2 ;;
esac
