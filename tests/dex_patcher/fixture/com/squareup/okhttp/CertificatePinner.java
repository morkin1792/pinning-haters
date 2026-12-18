package com.squareup.okhttp;

import java.security.cert.Certificate;
import java.util.Arrays;
import java.util.List;
import javax.net.ssl.SSLPeerUnverifiedException;

/** Shape of OkHttp 2.x's pinner: the two check overloads. */
public final class CertificatePinner {
    public void check(String hostname, List<Certificate> peerCertificates) throws SSLPeerUnverifiedException {
        if (peerCertificates.isEmpty()) return;
        throw new SSLPeerUnverifiedException("Certificate pinning failure! " + hostname);
    }

    public void check(String hostname, Certificate... peerCertificates) throws SSLPeerUnverifiedException {
        check(hostname, Arrays.asList(peerCertificates));
    }
}
