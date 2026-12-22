package a;

import org.bouncycastle.crypto.tls.Certificate;
import org.bouncycastle.tls.TlsServerCertificate;

/** An app's TlsAuthentication for BouncyCastle's TLS client, new and old API: refuses by throwing. */
public abstract class e {
    public abstract void notifyServerCertificate(int unrelated);

    public static final class a extends e {
        @Override
        public void notifyServerCertificate(int unrelated) {
            if (unrelated == 7) throw new IllegalStateException("not a certificate check");
        }

        public void notifyServerCertificate(TlsServerCertificate chain) {
            if (chain.length() != 3) throw new IllegalStateException("pin mismatch");
        }

        public void notifyServerCertificate(Certificate chain) {
            if (chain.length != 3) throw new IllegalStateException("pin mismatch");
        }
    }
}
