// SPDX-License-Identifier: GPL-3.0-or-later
package android.net.connectivity.org.chromium.net;

import java.security.KeyStore;

/** The members tls/http_engine.cpp uses, as Android 14 and 15 have them. */
public class X509Util {
    private static final Object sLock = new Object();
    private static KeyStore sTestKeyStore;
    public static int sLoaded = -1;  // how many certificates the test trust manager was last built from

    private static void ensureTestInitializedLocked() throws Exception {
        if (sTestKeyStore != null) return;
        sTestKeyStore = KeyStore.getInstance(KeyStore.getDefaultType());
        sTestKeyStore.load(null);
    }

    private static void reloadTestTrustManager() throws Exception {
        sLoaded = sTestKeyStore.size();
    }
}
