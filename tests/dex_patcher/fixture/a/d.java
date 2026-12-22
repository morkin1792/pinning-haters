package a;

import java.security.cert.CertificateException;
import java.security.cert.X509Certificate;
import javax.net.ssl.X509TrustManager;

/**
 * A TLS client written in Kotlin/Java, minified: the method that reads the server's certificate
 * message does the trust check with one interface call and then goes on with the handshake. `a` must
 * lose that call and nothing else; `b` and `c` each have only half of what identifies it.
 */
public final class d {
    private final X509TrustManager manager;

    public d(X509TrustManager manager) {
        this.manager = manager;
    }

    public String a(X509Certificate[] chain, String exchange) throws CertificateException {
        if (chain.length == 0) throw new IllegalStateException("Server sent no certificate");
        manager.checkServerTrusted(chain, exchange);
        for (X509Certificate c : chain) {
            if (exchange.equals(c.getSigAlgName())) return c.getSigAlgName();
        }
        throw new IllegalStateException("No suitable server certificate received");
    }

    /** The app's own checker calling the platform's: no message, not touched. */
    public void b(X509Certificate[] chain, String exchange) throws CertificateException {
        manager.checkServerTrusted(chain, exchange);
    }

    /** The message without the call. */
    public String c(int code) {
        return "Server sent no certificate" + code;
    }
}
