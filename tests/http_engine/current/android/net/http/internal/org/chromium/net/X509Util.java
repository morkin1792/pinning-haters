// SPDX-License-Identifier: GPL-3.0-or-later
package android.net.http.internal.org.chromium.net;

import java.security.KeyStore;

/** The members tls/http_engine.cpp uses, as Android 17 has them. */
public class X509Util {
    private static final Object sLock = new Object();
    private static KeyStore sTestKeyStore;
    private static final CertificateVerifierHolder sTestCertVerifier = new CertificateVerifierHolder();
    public static int sLoaded = -1;  // how many certificates the test verifier was last built from

    public static KeyStore getTestKeyStore() throws Exception {
        synchronized (sLock) {
            if (sTestKeyStore == null) {
                sTestKeyStore = KeyStore.getInstance(KeyStore.getDefaultType());
                sTestKeyStore.load(null);
            }
            return sTestKeyStore;
        }
    }

    private static class CertificateVerifierHolder {
        public void reinitialize() throws Exception {
            sLoaded = getTestKeyStore().size();
        }
    }
}
