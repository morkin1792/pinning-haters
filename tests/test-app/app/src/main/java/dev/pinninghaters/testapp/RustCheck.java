// SPDX-License-Identifier: GPL-3.0-or-later
package dev.pinninghaters.testapp;

/**
 * TLS from Rust (rustls) that trusts only the public root list compiled into its library, in the three
 * forms the crates ship it. No CA the phone trusts matters to it, so through a proxy it connects only
 * when the proxy's CA was put into those lists or the real server's chain is shown instead (`rust_tls`,
 * which needs `real_chain`). rust_pins also compares a pin in its own code: only the real chain passes.
 */
final class RustCheck {
    private static final String[] FORMS = {"webpki-roots 0.25", "webpki-roots 1", "webpki-root-certs 1"};

    private static final int PINNED = 3;

    private RustCheck() {}

    /** Null when connected, otherwise why not. */
    private static native String connect(int form, String address, String name, String pins);

    private static String connect(int form) {
        return connect(form, BuildConfig.TEST_HOST_PLAIN + ":443", BuildConfig.TEST_HOST_PLAIN, BuildConfig.TEST_PINS);
    }

    /** Null when the Rust library is there, otherwise the check's verdict. */
    private static String load(String check) {
        try {
            System.loadLibrary("rust_roots_fixture");
            System.loadLibrary("testrust");
            return null;
        } catch (UnsatisfiedLinkError e) {
            return check + " SKIP: libtestrust.so not bundled (build with cargo and its Android target)";
        }
    }

    static String runPins() {
        final String missing = load("rust_pins");
        if (missing != null) return missing;
        final String why = connect(PINNED);
        return "rust_pins " + (why == null ? "PASS: connected" : "FAIL: " + why);
    }

    static String run() {
        final String missing = load("rust_roots");
        if (missing != null) return missing;
        final StringBuilder out = new StringBuilder();
        boolean all = true;
        for (int form = 0; form < FORMS.length; form++) {
            final String why = connect(form);
            all &= why == null;
            out.append(form == 0 ? "" : "; ").append(FORMS[form]).append(": ").append(why == null ? "connected" : why);
        }
        return "rust_roots " + (all ? "PASS: " : "FAIL: ") + out;
    }
}
