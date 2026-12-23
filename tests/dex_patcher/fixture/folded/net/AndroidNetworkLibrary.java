package folded.net;

/**
 * The verifier entry point after R8 folded X509Util's static method into it, as newer Cronet builds ship it:
 * no static method with the entry point's shape is left to call.
 */
public final class AndroidNetworkLibrary {
    private AndroidNetworkLibrary() {}

    public static AndroidCertVerifyResult verifyServerCertificates(byte[][] certChain, String authType, String host,
                                                                   byte[] ocspResponse, byte[] sctList) {
        try {
            AndroidCertVerifyResult result =
                    TestRoots.SYSTEM.get().verify(certChain, authType, host, ocspResponse, sctList);
            if (result.getStatus() != 0 && !TestRoots.TEST.roots.isEmpty())
                result = TestRoots.TEST.get().verify(certChain, authType, host, ocspResponse, sctList);
            return result;
        } catch (IllegalArgumentException e) {
            return new AndroidCertVerifyResult(-1);
        }
    }

    public static void addTestRootCertificate(byte[] rootCert) {
        TestRoots.TEST.roots.add(rootCert);
    }
}
