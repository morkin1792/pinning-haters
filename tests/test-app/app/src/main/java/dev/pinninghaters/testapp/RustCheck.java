// SPDX-License-Identifier: GPL-3.0-or-later
package dev.pinninghaters.testapp;

/**
 * TLS from Rust (rustls) that trusts only the public root list compiled into its library, in the three
 * forms the crates ship it. No CA the phone trusts matters to it, so through a proxy it connects only
 * when the proxy's CA was put into those lists (`rust_tls`, which needs `real_chain`).
 */
final class RustCheck {
    private static final String[] FORMS = {"webpki-roots 0.25", "webpki-roots 1", "webpki-root-certs 1"};

    private RustCheck() {}

    /** Null when connected, otherwise why not. */
    private static native String connect(int form, String address, String name);

    static String run() {
        try {
            System.loadLibrary("rust_roots_fixture");
            System.loadLibrary("testrust");
        } catch (UnsatisfiedLinkError e) {
            return "rust_roots SKIP: libtestrust.so not bundled (build with cargo and its Android target)";
        }
        final StringBuilder out = new StringBuilder();
        boolean all = true;
        for (int form = 0; form < FORMS.length; form++) {
            final String why = connect(form, BuildConfig.TEST_HOST_PLAIN + ":443", BuildConfig.TEST_HOST_PLAIN);
            all &= why == null;
            out.append(form == 0 ? "" : "; ").append(FORMS[form]).append(": ").append(why == null ? "connected" : why);
        }
        return "rust_roots " + (all ? "PASS: " : "FAIL: ") + out;
    }
}
