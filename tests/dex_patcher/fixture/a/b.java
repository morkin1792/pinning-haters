package a;

import java.util.List;
import javax.net.ssl.SSLPeerUnverifiedException;

/**
 * A pinner after minification: no name left, only the message it throws. `a` is what the string
 * anchor must patch; `b` and `c` carry the same string in shapes that must be left alone.
 */
public final class b {
    public void a(String hostname, List<Object> peerCertificates) throws SSLPeerUnverifiedException {
        for (Object c : peerCertificates) {
            if (c.hashCode() == hostname.hashCode()) return;
        }
        throw new SSLPeerUnverifiedException("Certificate pinning failure!\n  Peer certificate chain:" + peerCertificates);
    }

    /** Returns a value: not a check. */
    public String b(String hostname) {
        return "Certificate pinning failure! " + hostname;
    }

    /** Void, but does not take the host name first. */
    public void c(int code) {
        if (code > 3) System.out.println("Certificate pinning failure! (" + code + ")");
    }
}
