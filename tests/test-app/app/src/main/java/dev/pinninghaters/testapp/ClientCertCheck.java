// SPDX-License-Identifier: GPL-3.0-or-later
package dev.pinninghaters.testapp;

import android.content.Context;
import java.io.BufferedReader;
import java.io.InputStream;
import java.io.InputStreamReader;
import java.io.OutputStream;
import java.net.ConnectException;
import java.nio.charset.StandardCharsets;
import android.security.keystore.KeyGenParameterSpec;
import android.security.keystore.KeyProperties;
import java.security.KeyPairGenerator;
import java.security.KeyStore;
import java.security.cert.X509Certificate;
import javax.net.ssl.KeyManagerFactory;
import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLSocket;
import javax.net.ssl.TrustManager;
import javax.net.ssl.X509TrustManager;

/**
 * Mutual TLS with a software key: the app loads a client certificate from a PKCS#12 it ships
 * (res/raw/client.p12) and presents it to a server that demands one. The server is a local
 * `openssl s_server -Verify 1` on TEST_MTLS (tests/test-app/mtls/serve.sh starts it on the phone), so
 * the check needs no network. It passes without the module too; what the module adds is on its
 * side: with `export_client_cert` the same key and certificate must appear under
 * /data/adb/pinning_haters/client_certs/.
 */
final class ClientCertCheck {
    private ClientCertCheck() {}

    private static final String HOST = "localhost";
    private static final int PORT = 18443;
    private static final String ALIAS = "ph_test_client";

    static String run(Context context) {
        try {
            KeyStore store = KeyStore.getInstance("PKCS12");
            try (InputStream in = context.getResources().openRawResource(R.raw.client)) {
                store.load(in, "testapp".toCharArray());
            }
            return connect("client_cert", store, "testapp".toCharArray());
        } catch (Throwable e) {
            return "client_cert FAIL: " + e;
        }
    }

    /**
     * The same handshake with a key that never leaves the Android Keystore. Nothing can export it;
     * what is checked is that the module's wrap leaves the handshake alone (and its log says why
     * there is no file).
     */
    static String runKeystore() {
        try {
            KeyStore store = KeyStore.getInstance("AndroidKeyStore");
            store.load(null);
            if (!store.containsAlias(ALIAS)) {
                KeyPairGenerator gen = KeyPairGenerator.getInstance(KeyProperties.KEY_ALGORITHM_EC, "AndroidKeyStore");
                gen.initialize(new KeyGenParameterSpec.Builder(ALIAS, KeyProperties.PURPOSE_SIGN)
                        .setDigests(KeyProperties.DIGEST_NONE, KeyProperties.DIGEST_SHA256, KeyProperties.DIGEST_SHA384, KeyProperties.DIGEST_SHA512)
                        .build());
                gen.generateKeyPair();
            }
            return connect("client_cert_keystore", store, null);
        } catch (Throwable e) {
            return "client_cert_keystore FAIL: " + e;
        }
    }

    private static String connect(String check, KeyStore store, char[] password) {
        try {
            KeyManagerFactory kmf = KeyManagerFactory.getInstance(KeyManagerFactory.getDefaultAlgorithm());
            kmf.init(store, password);
            // The local test server has a throwaway certificate; trust is not what this check is about.
            TrustManager[] trustAll = {new X509TrustManager() {
                @Override public void checkClientTrusted(X509Certificate[] chain, String authType) {}
                @Override public void checkServerTrusted(X509Certificate[] chain, String authType) {}
                @Override public X509Certificate[] getAcceptedIssuers() { return new X509Certificate[0]; }
            }};
            SSLContext tls = SSLContext.getInstance("TLS");
            tls.init(kmf.getKeyManagers(), trustAll, null);
            try (SSLSocket socket = (SSLSocket) tls.getSocketFactory().createSocket(HOST, PORT)) {
                socket.setSoTimeout(8000);
                socket.startHandshake();
                OutputStream out = socket.getOutputStream();
                out.write(("GET / HTTP/1.0\r\nHost: " + HOST + "\r\n\r\n").getBytes(StandardCharsets.US_ASCII));
                out.flush();
                String status = new BufferedReader(new InputStreamReader(socket.getInputStream(), StandardCharsets.US_ASCII)).readLine();
                // A server that rejects the certificate may just close: only an HTTP answer counts.
                if (status == null || !status.startsWith("HTTP/"))
                    return check + " FAIL: the server closed without answering (" + status + ")";
                return check + " PASS: a server that demands a client certificate answered (" + status + ")";
            }
        } catch (ConnectException e) {
            return check + " SKIP: no mutual-TLS test server on " + HOST + ":" + PORT + " (tests/test-app/mtls/serve.sh)";
        } catch (Throwable e) {
            return check + " FAIL: " + e;
        }
    }
}
