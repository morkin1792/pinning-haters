package org.rustls.platformverifier;

import android.content.Context;
import java.io.ByteArrayInputStream;
import java.security.cert.CertificateException;
import java.security.cert.CertificateFactory;
import java.security.cert.X509Certificate;
import java.util.Date;

/** Shape of rustls-platform-verifier's Java half: called from Rust, answers with a result object. */
final class CertificateVerifier {
    private CertificateVerifier() {}

    @SuppressWarnings("unused")
    private static VerificationResult verifyCertificateChain(Context context, String serverName, String authMethod,
                                                             String[] allowedEkus, byte[] ocspResponse, long time,
                                                             byte[][] certChain) {
        final X509Certificate leaf;
        try {
            leaf = (X509Certificate) CertificateFactory.getInstance("X.509")
                    .generateCertificate(new ByteArrayInputStream(certChain[0]));
        } catch (CertificateException e) {
            return new VerificationResult(StatusCode.InvalidEncoding, null);
        }
        try {
            leaf.checkValidity(new Date(time));
        } catch (CertificateException e) {
            return new VerificationResult(StatusCode.Expired, null);
        }
        if (ocspResponse == null) return new VerificationResult(StatusCode.Revoked, serverName);
        return new VerificationResult(StatusCode.Ok, null);
    }
}
