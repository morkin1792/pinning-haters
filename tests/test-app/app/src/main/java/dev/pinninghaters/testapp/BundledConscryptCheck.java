// SPDX-License-Identifier: GPL-3.0-or-later
package dev.pinninghaters.testapp;

import java.security.MessageDigest;
import java.security.cert.Certificate;
import java.security.cert.X509Certificate;
import java.util.Arrays;
import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLSocket;
import javax.net.ssl.TrustManager;
import org.conscrypt.Conscrypt;

/**
 * A Conscrypt inside the APK, with its own BoringSSL: nothing done to the platform's reaches it.
 * run() connects with a TrustManager that refuses every chain (`bundled_tls`). runPins() compares the
 * key hashes of the chain its session reports with TEST_PINS (`real_chain`).
 */
final class BundledConscryptCheck {
    private BundledConscryptCheck() {}

    private static Certificate[] peerChain() throws Exception {
        final SSLContext context = SSLContext.getInstance("TLS", Conscrypt.newProvider());
        context.init(null, new TrustManager[] {new Checks.RecordingTrustManager()}, null);
        try (SSLSocket socket = (SSLSocket) context.getSocketFactory().createSocket(BuildConfig.TEST_HOST_PLAIN, 443)) {
            socket.setSoTimeout(20000);
            socket.startHandshake();
            return socket.getSession().getPeerCertificates();
        }
    }

    static String run() {
        try {
            return "bundled_conscrypt PASS: " + peerChain().length + " certificates, refused by the app's TrustManager";
        } catch (Throwable e) {
            return "bundled_conscrypt FAIL: " + e;
        }
    }

    static String runPins() {
        try {
            final Certificate[] chain = peerChain();
            for (Certificate cert : chain) {
                final String pin = android.util.Base64.encodeToString(
                        MessageDigest.getInstance("SHA-256").digest(cert.getPublicKey().getEncoded()), android.util.Base64.NO_WRAP);
                if (Arrays.asList(BuildConfig.TEST_PINS.split(",")).contains(pin))
                    return "bundled_conscrypt_pins PASS: " + ((X509Certificate) cert).getSubjectX500Principal().getName();
            }
            return "bundled_conscrypt_pins FAIL: no key in the chain matches a pin (leaf issuer "
                    + ((X509Certificate) chain[0]).getIssuerX500Principal().getName() + ")";
        } catch (Throwable e) {
            return "bundled_conscrypt_pins FAIL: " + e;
        }
    }
}
