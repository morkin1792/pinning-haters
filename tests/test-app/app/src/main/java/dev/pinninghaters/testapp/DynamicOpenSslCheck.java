// SPDX-License-Identifier: GPL-3.0-or-later
package dev.pinninghaters.testapp;

/**
 * Native pinning by hand over a shared OpenSSL bundled with the app (libtestdyn.so →
 * libssl.so/libcrypto.so): after the handshake the native code reads the peer chain from libssl and
 * compares public-key hashes with TEST_PINS. The handshake itself is let through by the bundled-TLS
 * verification hooks; the comparison passes only when the getters return the real chain
 * (`real_chain`).
 */
final class DynamicOpenSslCheck {
    private DynamicOpenSslCheck() {}

    private static native String connect(String host, String pins);

    static String run() {
        try {
            System.loadLibrary("testdyn");
        } catch (UnsatisfiedLinkError e) {
            return "dynamic_openssl SKIP: libtestdyn.so not bundled (build with OPENSSL_DIR holding a shared build)";
        }
        try {
            String r = connect(BuildConfig.TEST_HOST_PLAIN, BuildConfig.TEST_PINS);
            return (r.contains("pinned=yes") && r.contains("leaf_views_agree=yes") ? "dynamic_openssl PASS: " : "dynamic_openssl FAIL: ") + r;
        } catch (Throwable e) {
            return "dynamic_openssl FAIL: " + e;
        }
    }
}
