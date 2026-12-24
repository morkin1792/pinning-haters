// SPDX-License-Identifier: GPL-3.0-or-later
package dev.pinninghaters.testapp;

/**
 * An mbedTLS linked into the app's own library with its functions hidden (libtestmbedtls.so, built by
 * build_manual.sh when MBEDTLS_DIR is set), against an untrusted-root host and with a pin in its verify
 * callback that no certificate meets. No import slot exists, so only the hook in its public-key tables
 * (`bundled_tls` surface) can make this pass.
 */
final class StaticMbedTlsCheck {
    private StaticMbedTlsCheck() {}

    private static native String connect(String host);

    static String run() {
        try {
            System.loadLibrary("testmbedtls");
        } catch (UnsatisfiedLinkError e) {
            return "static_mbedtls SKIP: libtestmbedtls.so not bundled (build with MBEDTLS_DIR set)";
        }
        final String r = connect(Checks.UNTRUSTED_HOST);
        return "static_mbedtls " + (r.endsWith("connected, verify_result=0x0") ? "PASS: " : "FAIL: ") + r;
    }
}
