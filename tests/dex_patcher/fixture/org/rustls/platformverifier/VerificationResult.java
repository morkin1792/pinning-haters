package org.rustls.platformverifier;

final class VerificationResult {
    final String message;
    private final int code;  // read by the Rust side through JNI

    VerificationResult(StatusCode status, String message) {
        this.code = status.value;
        this.message = message;
    }
}
