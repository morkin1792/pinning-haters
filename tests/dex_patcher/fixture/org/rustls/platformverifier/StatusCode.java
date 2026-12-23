package org.rustls.platformverifier;

// Same members as rustls-platform-verifier's Kotlin enum.
enum StatusCode {
    Ok(0), Unavailable(1), Expired(2), UnknownCert(3), Revoked(4), InvalidEncoding(5), InvalidExtension(6);

    final int value;

    StatusCode(int value) { this.value = value; }
}
