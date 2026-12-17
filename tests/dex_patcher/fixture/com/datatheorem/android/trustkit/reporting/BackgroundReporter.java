package com.datatheorem.android.trustkit.reporting;

import com.datatheorem.android.trustkit.config.DomainPinningPolicy;
import com.datatheorem.android.trustkit.pinning.PinningValidationResult;
import java.security.cert.X509Certificate;
import java.util.ArrayList;
import java.util.List;

/**
 * Shape of TrustKit-Android's BackgroundReporter.pinValidationFailed: loops over both chains, builds a
 * report, rate-limits it, then posts it to the report URIs and broadcasts it locally. A try/catch and a
 * switch keep the nop-fill and tries-untouched rules exercised.
 */
public class BackgroundReporter {
    public void pinValidationFailed(String serverHostname, Integer serverPort,
                                    List<X509Certificate> servedCertificateChain,
                                    List<X509Certificate> validatedCertificateChain,
                                    DomainPinningPolicy serverConfig, PinningValidationResult validationResult) {
        List<String> served = new ArrayList<>();
        for (X509Certificate c : servedCertificateChain) served.add(c.toString());
        try {
            switch (validationResult.ordinal()) {
                case 1: System.out.println("pin mismatch " + serverHostname + ":" + serverPort);
                    break;
                case 2: System.out.println("untrusted chain " + validatedCertificateChain.size());
                    break;
                default: break;
            }
            sendReport(served, serverConfig.getReportUris().size());
        } catch (RuntimeException e) {
            System.out.println("report failed " + e);
        }
    }

    protected void sendReport(List<String> report, int uris) {
        System.out.println("sending " + report.size() + " to " + uris);
    }
}
