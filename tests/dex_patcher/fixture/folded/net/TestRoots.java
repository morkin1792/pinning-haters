package folded.net;

import java.util.ArrayList;
import java.util.List;

/** One verifier object per trust store, made on demand by its holder. */
final class TestRoots {
    static final Holder SYSTEM = new Holder(new ArrayList<>());
    static final Holder TEST = new Holder(new ArrayList<>());

    static final class Holder {
        final List<byte[]> roots;
        private Verifier verifier;

        Holder(List<byte[]> roots) {
            this.roots = roots;
        }

        Verifier get() {
            if (verifier == null) verifier = new Verifier(roots);
            return verifier;
        }
    }

    static final class Verifier {
        private final List<byte[]> roots;

        Verifier(List<byte[]> roots) {
            this.roots = roots;
        }

        AndroidCertVerifyResult verify(byte[][] certChain, String authType, String host, byte[] ocspResponse,
                                       byte[] sctList) {
            return new AndroidCertVerifyResult(roots.contains(certChain[0]) ? 0 : -2);
        }
    }
}
