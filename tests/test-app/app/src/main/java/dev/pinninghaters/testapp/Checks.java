// SPDX-License-Identifier: GPL-3.0-or-later
package dev.pinninghaters.testapp;

import java.io.IOException;
import java.net.URL;
import java.security.MessageDigest;
import java.security.cert.Certificate;
import java.security.cert.CertificateException;
import java.security.cert.X509Certificate;
import java.util.concurrent.atomic.AtomicBoolean;
import javax.net.ssl.HttpsURLConnection;
import javax.net.ssl.SSLContext;
import javax.net.ssl.TrustManager;
import javax.net.ssl.X509TrustManager;
import okhttp3.CertificatePinner;
import okhttp3.OkHttpClient;
import okhttp3.Request;
import okhttp3.Response;

/**
 * The four checks that distinguish this architecture (plan §1.14). Each returns a one-line verdict.
 * With an interception proxy in front of TEST_HOST and the package targeted at tier max:
 *   custom_trustmanager   PASS  (conscrypt wrap; the TrustManager must still have been invoked)
 *   nsc_pins              PASS  (conscrypt wrap)
 *   okhttp_pinner         PASS  (DEX patch of CertificatePinner.check*)
 *   post_handshake_digest FAIL  (app code compares the chain it reads: PASS only with real_chain)
 */
final class Checks {
    private Checks() {}

    private static final String URL = "https://" + BuildConfig.TEST_HOST + "/";
    /** A public server whose root no phone trusts. */
    static final String UNTRUSTED_HOST = "untrusted-root.testserver.host";
    private static final String BOGUS_PIN = "sha256/AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=";

    /** Rejects every chain, and records that it was asked. */
    static final class RecordingTrustManager implements X509TrustManager {
        final AtomicBoolean invoked = new AtomicBoolean(false);

        @Override
        public void checkClientTrusted(X509Certificate[] chain, String authType) throws CertificateException {
            throw new CertificateException("client auth not expected");
        }

        @Override
        public void checkServerTrusted(X509Certificate[] chain, String authType) throws CertificateException {
            invoked.set(true);
            throw new CertificateException("RecordingTrustManager rejects everything");
        }

        @Override
        public X509Certificate[] getAcceptedIssuers() {
            return new X509Certificate[0];
        }
    }

    static String customTrustManager() {
        RecordingTrustManager tm = new RecordingTrustManager();
        try {
            SSLContext ctx = SSLContext.getInstance("TLS");
            ctx.init(null, new TrustManager[] {tm}, null);
            HttpsURLConnection c = (HttpsURLConnection) new URL(URL).openConnection();
            c.setSSLSocketFactory(ctx.getSocketFactory());
            int code = c.getResponseCode();
            c.disconnect();
            if (!tm.invoked.get()) return "custom_trustmanager FAIL: handshake ok but TrustManager was never invoked (replaced, not wrapped?)";
            return "custom_trustmanager PASS: HTTP " + code + ", TrustManager invoked and overridden";
        } catch (Exception e) {
            return "custom_trustmanager FAIL: " + e + (tm.invoked.get() ? " (TrustManager invoked)" : " (TrustManager NOT invoked)");
        }
    }

    static String nscPins() {
        try {
            HttpsURLConnection c = (HttpsURLConnection) new URL(URL).openConnection();
            int code = c.getResponseCode();
            c.disconnect();
            return "nsc_pins PASS: HTTP " + code + " despite a non-matching network_security_config pin-set";
        } catch (Exception e) {
            return "nsc_pins FAIL: " + e;
        }
    }

    static String okhttpPinner() {
        OkHttpClient client = new OkHttpClient.Builder()
                .certificatePinner(new CertificatePinner.Builder().add(BuildConfig.TEST_HOST, BOGUS_PIN).build())
                .build();
        try (Response r = client.newCall(new Request.Builder().url(URL).build()).execute()) {
            return "okhttp_pinner PASS: HTTP " + r.code() + " despite a non-matching CertificatePinner";
        } catch (IOException e) {
            return "okhttp_pinner FAIL: " + e;
        }
    }

    /**
     * OkHttp's pinner with the server's real pins (TEST_PINS), which is what an app ships. The DEX
     * patch makes it pass like any other pin; with `surfaces.java_dex` off it passes only when OkHttp
     * is shown the real chain (`real_chain`). React Native's networking is this code path.
     * It talks to TEST_HOST_PLAIN, a host outside this app's deliberately wrong NSC pin-set: OkHttp
     * runs the platform TrustManager a second time after the handshake (its chain cleaner), where
     * no hook can override a rejection, so on TEST_HOST only the DEX patch could ever pass.
     */
    static String okhttpRealPins() {
        try {
            CertificatePinner.Builder pins = new CertificatePinner.Builder();
            for (String pin : BuildConfig.TEST_PINS.split(",")) pins.add(BuildConfig.TEST_HOST_PLAIN, "sha256/" + pin.trim());
            OkHttpClient client = new OkHttpClient.Builder().certificatePinner(pins.build()).build();
            try (Response r = client.newCall(new Request.Builder().url("https://" + BuildConfig.TEST_HOST_PLAIN + "/").build()).execute()) {
                return "okhttp_real_pins PASS: HTTP " + r.code() + " with the server's real pins";
            }
        } catch (Exception e) {
            return "okhttp_real_pins FAIL: " + e;
        }
    }

    /** The interception scenario without a proxy: a chain platform trust rejects. */
    static String untrustedChain() {
        try {
            HttpsURLConnection c = (HttpsURLConnection) new URL("https://" + UNTRUSTED_HOST + "/").openConnection();
            int code = c.getResponseCode();
            c.disconnect();
            return "untrusted_chain PASS: HTTP " + code + " from " + UNTRUSTED_HOST + " (platform trust overridden)";
        } catch (Exception e) {
            return "untrusted_chain FAIL: " + e;
        }
    }

    /**
     * App code that pins by hand after the handshake: read the chain the session reports and compare
     * each public key's SHA-256 with TEST_PINS (the real server's keys). No library, nothing to patch;
     * it passes only when the module shows the app the server's real chain (`real_chain`).
     */
    static String postHandshakeDigest() {
        try {
            HttpsURLConnection c = (HttpsURLConnection) new URL(URL).openConnection();
            c.connect();
            Certificate[] chain = c.getServerCertificates();
            c.disconnect();
            for (Certificate cert : chain) {
                String pin = android.util.Base64.encodeToString(
                        MessageDigest.getInstance("SHA-256").digest(cert.getPublicKey().getEncoded()), android.util.Base64.NO_WRAP);
                for (String want : BuildConfig.TEST_PINS.split(","))
                    if (pin.equals(want.trim()))
                        return "post_handshake_digest PASS: " + ((X509Certificate) cert).getSubjectX500Principal().getName() + " matches a pin";
            }
            return "post_handshake_digest FAIL: no key in the chain matches a pin (leaf issuer "
                    + ((X509Certificate) chain[0]).getIssuerX500Principal().getName() + ")";
        } catch (Exception e) {
            return "post_handshake_digest FAIL: " + e;
        }
    }
}
