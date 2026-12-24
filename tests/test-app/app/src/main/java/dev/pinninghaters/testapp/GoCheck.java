// SPDX-License-Identifier: GPL-3.0-or-later
package dev.pinninghaters.testapp;

/**
 * TLS from Go: it reads the CA files itself and compares a pin in its own code, so through a proxy it
 * connects only when it is shown the real server's chain (`go_tls`, which needs `real_chain`).
 */
final class GoCheck {
    private GoCheck() {}

    /** Null when connected, otherwise why not. */
    private static native String connect(String address, String server, String pins);

    static String run() {
        try {
            System.loadLibrary("go_tls_fixture");
            System.loadLibrary("testgo");
        } catch (UnsatisfiedLinkError e) {
            return "go_pins SKIP: libtestgo.so not bundled (build with go)";
        }
        final String why = connect(BuildConfig.TEST_HOST_PLAIN + ":443", BuildConfig.TEST_HOST_PLAIN, BuildConfig.TEST_PINS);
        return "go_pins " + (why == null ? "PASS: connected" : "FAIL: " + why);
    }
}
