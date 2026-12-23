// SPDX-License-Identifier: GPL-3.0-or-later
import java.io.File;
import java.io.FileInputStream;
import java.net.InetAddress;
import java.security.KeyStore;
import java.security.Provider;
import java.security.SecureRandom;
import java.security.cert.Certificate;
import java.security.cert.X509Certificate;
import java.util.Arrays;
import java.util.Collections;
import javax.net.ssl.KeyManagerFactory;
import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLServerSocket;
import javax.net.ssl.SSLSocket;
import javax.net.ssl.TrustManager;
import javax.net.ssl.X509TrustManager;

/** Main LIBCHECK DIR KEYSTORE: see run.sh. */
public class Main {
    static native boolean install(String library);
    static native void addReal(byte[] der);

    static final char[] PASSWORD = "changeit".toCharArray();

    /** Must never be asked: verifyCertificateChain is patched out. */
    static class Refuse implements X509TrustManager {
        public void checkClientTrusted(X509Certificate[] c, String a) { throw new AssertionError(); }
        public void checkServerTrusted(X509Certificate[] c, String a) { throw new AssertionError("trust manager asked"); }
        public X509Certificate[] getAcceptedIssuers() { return new X509Certificate[0]; }
    }

    /** The peer certificates a Conscrypt client sees at a server that presents the entry `alias` of `keys`. */
    static Certificate[] connect(Provider conscrypt, KeyStore keys, String alias, String protocol) throws Exception {
        KeyStore one = KeyStore.getInstance("PKCS12");
        one.load(null, null);
        one.setKeyEntry(alias, keys.getKey(alias, PASSWORD), PASSWORD, keys.getCertificateChain(alias));
        KeyManagerFactory kmf = KeyManagerFactory.getInstance(KeyManagerFactory.getDefaultAlgorithm());
        kmf.init(one, PASSWORD);
        SSLContext server = SSLContext.getInstance("TLS", "SunJSSE");
        server.init(kmf.getKeyManagers(), null, null);
        try (SSLServerSocket listener = (SSLServerSocket) server.getServerSocketFactory()
                .createServerSocket(0, 1, InetAddress.getLoopbackAddress())) {
            Thread thread = new Thread(() -> {
                try (SSLSocket s = (SSLSocket) listener.accept()) {
                    s.getOutputStream().write(s.getInputStream().read() + 1);
                } catch (Exception e) {
                    e.printStackTrace();
                }
            });
            thread.start();
            SSLContext client = SSLContext.getInstance("TLS", conscrypt);
            client.init(null, new TrustManager[] {new Refuse()}, new SecureRandom());
            try (SSLSocket s = (SSLSocket) client.getSocketFactory()
                    .createSocket(listener.getInetAddress(), listener.getLocalPort())) {
                s.setEnabledProtocols(new String[] {protocol});
                s.startHandshake();
                s.getOutputStream().write(41);
                if (s.getInputStream().read() != 42) throw new AssertionError("no data through the connection");
                return s.getSession().getPeerCertificates();
            } finally {
                thread.join();
            }
        }
    }

    static void expect(String what, Certificate[] want, Certificate[] got) {
        if (!Arrays.equals(want, got)) throw new AssertionError(what + ": got " + Arrays.toString(got));
    }

    public static void main(String[] args) throws Exception {
        System.load(args[0]);
        if (!install(new File(args[1], "libconscrypt_openjdk_jni-linux-x86_64.so").getPath()))
            throw new AssertionError("table entry not swapped");
        Provider conscrypt = (Provider) Class.forName("org.conscrypt.Conscrypt").getMethod("newProvider").invoke(null);

        KeyStore keys = KeyStore.getInstance("PKCS12");
        try (FileInputStream in = new FileInputStream(args[2])) { keys.load(in, PASSWORD); }
        // Any real certificates will do for the real server's chain, so three of the JDK's own roots.
        KeyStore roots = KeyStore.getInstance(new File(System.getProperty("java.home"), "lib/security/cacerts"), PASSWORD);
        Certificate[] real = new Certificate[3];
        int n = 0;
        for (String alias : Collections.list(roots.aliases()).subList(0, real.length)) {
            real[n] = roots.getCertificate(alias);
            addReal(real[n++].getEncoded());
        }
        for (String protocol : new String[] {"TLSv1.2", "TLSv1.3"}) {
            expect(protocol + ", chain known", real, connect(conscrypt, keys, "served.test", protocol));
            expect(protocol + ", chain not known", keys.getCertificateChain("other.test"),
                   connect(conscrypt, keys, "other.test", protocol));
        }
        System.out.println("conscrypt_chain: ok");
    }
}
