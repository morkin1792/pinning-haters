package a;

import javax.net.ssl.HostnameVerifier;
import javax.net.ssl.SSLSession;

/** A minified app's host name verifiers: only what the platform interface declares keeps its name. */
public class c implements HostnameVerifier {
    @Override
    public boolean verify(String host, SSLSession session) {
        return host != null && session != null && host.length() > 3;
    }

    /** Decoy: the name without the platform's shape. */
    public boolean verify(String expected, String digest) {
        return expected != null && expected.equals(digest);
    }

    /** Decoy: an interface that declares the method again and has no code for it. */
    public interface b extends HostnameVerifier {
        @Override
        boolean verify(String host, SSLSession session);
    }

    static final class a implements b {
        @Override
        public boolean verify(String host, SSLSession session) {
            return session.isValid() && host.equals(session.getPeerHost());
        }
    }

    /** Decoy: calls the method through a class that only inherits it. */
    static final class d extends c {
        static boolean call(d verifier, SSLSession session) {
            return verifier.verify("host", session);
        }
    }
}
