// SPDX-License-Identifier: GPL-3.0-or-later
// pinning-haters — Zygisk-based TLS certificate pinning bypass for Android.
// Copyright (C) 2026 morkin1792 and contributors.
//
// This program is free software: you can redistribute it and/or modify it under the terms of the
// GNU General Public License as published by the Free Software Foundation, either version 3 of the
// License, or (at your option) any later version. This program is distributed WITHOUT ANY WARRANTY;
// see <https://www.gnu.org/licenses/> for details.
#include "targets.h"

// Category A: Java/Kotlin pinning that runs AFTER the handshake, reading the negotiated chain. Only
// that belongs here. Anything invoked as a TrustManager during the handshake is already reached by
// the conscrypt custom_verify wrap (targets_native.cpp) — bootclasspath classes are AOT-compiled
// into the boot image before this module exists, and interface methods have no bytecode. Before
// adding an entry, check which side of the handshake it runs on. Rows are for libraries that many
// apps ship; a single vendor's SDK does not get one (real_chain covers what reads the session's
// chain). A row's class is matched in any package, so a copy that was moved on the way into an SDK, or
// that has the library's older package name, needs no second row. The one exception to the handshake
// rule is a library that turns the TrustManager's rejection into an outbound signal (PIN_REPORTING
// below): the wrap overrides the verdict but, by design, not that side effect.
namespace ph {

using enum ReplacementKind;

const JavaTarget kJavaTargets[] = {
    // OkHttp CertificatePinner: RealConnection calls it after connectTls() succeeded, reading
    // handshake.peerCertificates. The conscrypt wrap has already said "ok" by then. The two `check`
    // forms of 3.x are also those of OkHttp 2.x, still inside old SDKs as com.squareup.okhttp.
    {"Lokhttp3/CertificatePinner;", "check", "(Ljava/lang/String;Ljava/util/List;)V", RETURN_VOID, Tier::MAX,
     SurfaceId::OKHTTP_PINNER, "okhttp3.CertificatePinner.check(String, List) 3.x-5.x"},
    {"Lokhttp3/CertificatePinner;", "check", "(Ljava/lang/String;[Ljava/security/cert/Certificate;)V", RETURN_VOID,
     Tier::MAX, SurfaceId::OKHTTP_PINNER, "okhttp3.CertificatePinner.check(String, Certificate...) 3.x"},
    {"Lokhttp3/CertificatePinner;", "check$okhttp", "(Ljava/lang/String;Lkotlin/jvm/functions/Function0;)V",
     RETURN_VOID, Tier::MAX, SurfaceId::OKHTTP_PINNER, "okhttp3.CertificatePinner.check$okhttp(String, Function0) 4.x-5.x"},
    {"Lokhttp3/CertificatePinner;", "check", "(Ljava/lang/String;Lkotlin/jvm/functions/Function0;)V", RETURN_VOID,
     Tier::MAX, SurfaceId::OKHTTP_PINNER, "okhttp3.CertificatePinner.check(String, Function0) 4.0-4.2"},

    // Conscrypt bundled by the app (org.conscrypt:conscrypt-android, used by OkHttp's ConscryptPlatform
    // and gRPC) and the copy Google Play services may install through ProviderInstaller
    // (jarjar'd under com.google.android.gms.org.conscrypt): their BoringSSL is statically linked,
    // so the platform wrap in libjavacrypto never sees these handshakes. The chain check is the
    // Java SSLHandshakeCallbacks.verifyCertificateChain, which calls the TrustManager and throws;
    // returning instead skips it (a replacement, not a wrap: the TrustManager is not invoked).
    // Measured on API 30 with the Conscrypt APEX: ProviderInstaller loads no second stack there,
    // so these rows report present=no on such devices; they are for older or bundled setups.
#define CONSCRYPT_ROW(cls, what)                                                                          \
    {cls, "verifyCertificateChain", "([[BLjava/lang/String;)V", RETURN_VOID, Tier::MAX, SurfaceId::BUNDLED_TLS, \
     "bundled Conscrypt " what ".verifyCertificateChain"}
    CONSCRYPT_ROW("Lorg/conscrypt/ConscryptEngine;", "ConscryptEngine"),
    CONSCRYPT_ROW("Lorg/conscrypt/ConscryptFileDescriptorSocket;", "ConscryptFileDescriptorSocket"),
#undef CONSCRYPT_ROW

    // BouncyCastle's own TLS client, new API (org.bouncycastle.tls) and old (org.bouncycastle.crypto.tls).
    // It never decides about the server: it hands the certificate to the notifyServerCertificate of a
    // TlsAuthentication the app wrote (or of BouncyCastle's JSSE provider), which refuses by throwing.
    // Every implementation returns at once instead. The interface belongs to the library, so an app that
    // minified BouncyCastle's names away is not found.
    {nullptr, "notifyServerCertificate", "(Lorg/bouncycastle/tls/TlsServerCertificate;)V", RETURN_VOID, Tier::MAX,
     SurfaceId::BUNDLED_TLS, "BouncyCastle TLS: notifyServerCertificate(TlsServerCertificate), any class"},
    {nullptr, "notifyServerCertificate", "(Lorg/bouncycastle/crypto/tls/Certificate;)V", RETURN_VOID, Tier::MAX,
     SurfaceId::BUNDLED_TLS, "BouncyCastle TLS: notifyServerCertificate(Certificate), old API, any class"},

    // Certificate Transparency (com.appmattus, com.babylon before 2.0) runs after the handshake on the
    // negotiated chain, as an OkHttp interceptor, a HostnameVerifier wrapper or a TrustManager
    // wrapper. All three consult enabledForCertificateTransparency(host) first; answering false
    // disables CT for every host without touching the delegate hostname check, which is why the
    // HostnameVerifier variant is not patched to `true`. The interceptor pass-through stays as the
    // fallback for builds where that private method was renamed by R8.
    {"Lcom/appmattus/certificatetransparency/internal/verifier/CertificateTransparencyBase;",
     "enabledForCertificateTransparency", "(Ljava/lang/String;)Z", RETURN_FALSE, Tier::MAX, SurfaceId::CERT_TRANSPARENCY,
     "certificatetransparency CertificateTransparencyBase.enabledForCertificateTransparency"},
    {"Lcom/appmattus/certificatetransparency/internal/verifier/CertificateTransparencyInterceptor;", "intercept",
     "(Lokhttp3/Interceptor$Chain;)Lokhttp3/Response;", INTERCEPTOR_PROCEED, Tier::MAX, SurfaceId::CERT_TRANSPARENCY,
     "certificatetransparency OkHttp interceptor"},

    // Chromium (WebView, Cronet, HTTP/3) verifies chains in Java, in the provider's own DEX: native
    // CertVerifyProcAndroid calls the @CalledByNative AndroidNetworkLibrary.verifyServerCertificates,
    // which delegates to X509Util (R8-renamed). Native insists on a NON-EMPTY verified chain with an
    // OK status, so a fabricated result object does not do; instead the leaf of the chain under
    // verification is registered as a root of Chromium's own test trust store
    // (addTestRootCertificate, also @CalledByNative and therefore name-stable) and the real inner
    // verifier runs, succeeds against that anchor, and returns a proper result. is_issued_by_known_root
    // stays false, so no pin enforcement either. The provider APK's oat is hidden by the stat
    // fallback, which is what makes its DEX reachable here. 5-argument (2023+) and 3-argument shapes.
    {"Lorg/chromium/net/AndroidNetworkLibrary;", "verifyServerCertificates",
     "([[BLjava/lang/String;Ljava/lang/String;[B[B)Lorg/chromium/net/AndroidCertVerifyResult;", CHROMIUM_TRUST_LEAF,
     Tier::MAX, SurfaceId::CHROMIUM, "chromium AndroidNetworkLibrary.verifyServerCertificates (5 args)"},
    {"Lorg/chromium/net/AndroidNetworkLibrary;", "verifyServerCertificates",
     "([[BLjava/lang/String;Ljava/lang/String;)Lorg/chromium/net/AndroidCertVerifyResult;", CHROMIUM_TRUST_LEAF,
     Tier::MAX, SurfaceId::CHROMIUM, "chromium AndroidNetworkLibrary.verifyServerCertificates (3 args)"},

    // Cronet's own pins. Chromium skips them for a chain that does not end in a built-in root, which
    // is what the verifier patch above produces, unless the app turned that exemption off
    // (enablePublicKeyPinningBypassForLocalTrustAnchors(false)); then native code enforces the pins
    // and the request dies with ERR_SSL_PINNED_KEY_NOT_IN_CERT_CHAIN. Both builder methods become
    // `return this`: no pin is ever registered and the exemption keeps its default (on). The names
    // are the contract between Cronet's API and implementation jars, so minification keeps them.
    // Embedded Cronet only: android.net.http.HttpEngine is precompiled boot class path code, which no
    // DEX patch reaches. tls/http_engine.cpp covers it through JNI.
    {"Lorg/chromium/net/impl/CronetEngineBuilderImpl;", "addPublicKeyPins",
     "(Ljava/lang/String;Ljava/util/Set;ZLjava/util/Date;)Lorg/chromium/net/impl/CronetEngineBuilderImpl;", RETURN_THIS,
     Tier::MAX, SurfaceId::CRONET_PINS, "Cronet CronetEngineBuilderImpl.addPublicKeyPins"},
    {"Lorg/chromium/net/impl/CronetEngineBuilderImpl;", "enablePublicKeyPinningBypassForLocalTrustAnchors",
     "(Z)Lorg/chromium/net/impl/CronetEngineBuilderImpl;", RETURN_THIS, Tier::MAX, SurfaceId::CRONET_PINS,
     "Cronet CronetEngineBuilderImpl.enablePublicKeyPinningBypassForLocalTrustAnchors"},

    // rustls-platform-verifier, the usual way a Rust library trusts what Android trusts: rustls hands the
    // chain to this class over JNI and does the rest itself, the host name included. It builds its own
    // TrustManager over the system and user CAs and calls checkServerTrusted on it directly, so no
    // conscrypt hook sees the question, and it then asks for revocation information, which a proxy's
    // certificate does not carry. The Rust side looks the class up by name, so apps keep its name.
    {"Lorg/rustls/platformverifier/CertificateVerifier;", "verifyCertificateChain",
     "(Landroid/content/Context;Ljava/lang/String;Ljava/lang/String;[Ljava/lang/String;[BJ[[B)"
     "Lorg/rustls/platformverifier/VerificationResult;",
     RETURN_OK_RESULT, Tier::MAX, SurfaceId::RUST_TLS, "rustls-platform-verifier CertificateVerifier.verifyCertificateChain",
     "(Lorg/rustls/platformverifier/StatusCode;Ljava/lang/String;)V", "Ok"},

    // Pin-failure reporting. The conscrypt wrap keeps the TrustManager running and only discards its
    // verdict, so TrustKit's PinningTrustManager still records the "failure" and hands it to its
    // reporter, which POSTs the served chain (the proxy's CA included) to every report-uri, by default
    // also Data Theorem's endpoint, and broadcasts it in-process. That is an off-device, on-by-default
    // interception signal, louder than anything the wrap avoids, so the reporter entry point returns
    // at once: no report, no broadcast, no log line. checkServerTrusted itself still runs.
    {"Lcom/datatheorem/android/trustkit/reporting/BackgroundReporter;", "pinValidationFailed",
     "(Ljava/lang/String;Ljava/lang/Integer;Ljava/util/List;Ljava/util/List;"
     "Lcom/datatheorem/android/trustkit/config/DomainPinningPolicy;"
     "Lcom/datatheorem/android/trustkit/pinning/PinningValidationResult;)V",
     RETURN_VOID, Tier::MAX, SurfaceId::PIN_REPORTING, "TrustKit-Android BackgroundReporter.pinValidationFailed (1.x)"},

    // Flutter "Dart-side" pinning packages mostly are not Dart-side at all: their check runs in the
    // plugin's Android code, which fetches the server's certificate digest over its own
    // HttpsURLConnection and compares it with the list Dart passed. That Java method is a DEX
    // target like any other; the Dart side only sees "CONNECTION_SECURE". Pure-Dart comparisons
    // (SecureSocket.peerCertificate) stay out of reach (libapp.so marker, compat).
    {"Ldiefferson/http_certificate_pinning/HttpCertificatePinningPlugin;", "checkConnexion",
     "(Ljava/lang/String;Ljava/util/List;Ljava/util/Map;ILjava/lang/String;)Z", RETURN_TRUE, Tier::MAX,
     SurfaceId::DART_PINNING, "Flutter http_certificate_pinning: Android-side fingerprint check"},
    {"Lcom/macif/plugin/sslpinningplugin/SslPinningPlugin;", "checkConnexion",
     "(Ljava/lang/String;Ljava/util/List;Ljava/util/Map;ILjava/lang/String;Ljava/lang/String;)Z", RETURN_TRUE, Tier::MAX,
     SurfaceId::DART_PINNING, "Flutter ssl_pinning_plugin: Android-side fingerprint check"},

    // Hostname verification is not pinning. Opt-in via relax_hostname_verification; see §1.10.
    // javax.net.ssl.HostnameVerifier is a platform interface, so every implementation keeps this name
    // and signature however hard the app is minified: OkHttp's (all versions), Apache's, the app's own.
    {nullptr, "verify", "(Ljava/lang/String;Ljavax/net/ssl/SSLSession;)Z", RETURN_TRUE, Tier::MAX,
     SurfaceId::HOSTNAME_VERIFIER, "HostnameVerifier.verify(String, SSLSession), any class"},
    {"Lokhttp3/internal/tls/OkHostnameVerifier;", "verify", "(Ljava/lang/String;Ljava/security/cert/X509Certificate;)Z",
     RETURN_TRUE, Tier::MAX, SurfaceId::HOSTNAME_VERIFIER, "OkHttp OkHostnameVerifier.verify(String, X509Certificate)"},
    // Apache HttpClient as bundled by the app. The platform copy (org.apache.http.legacy) is a
    // dexpreopted system library and is not reached by the DEX path.
    {"Lorg/apache/http/conn/ssl/AbstractVerifier;", "verify", "(Ljava/lang/String;Ljavax/net/ssl/SSLSocket;)V",
     RETURN_VOID, Tier::MAX, SurfaceId::HOSTNAME_VERIFIER, "apache AbstractVerifier.verify(String, SSLSocket)"},
    {"Lorg/apache/http/conn/ssl/AbstractVerifier;", "verify", "(Ljava/lang/String;Ljava/security/cert/X509Certificate;)V",
     RETURN_VOID, Tier::MAX, SurfaceId::HOSTNAME_VERIFIER, "apache AbstractVerifier.verify(String, X509Certificate)"},
    {"Lorg/apache/http/conn/ssl/AbstractVerifier;", "verify",
     "(Ljava/lang/String;[Ljava/lang/String;[Ljava/lang/String;Z)V", RETURN_VOID, Tier::MAX,
     SurfaceId::HOSTNAME_VERIFIER, "apache AbstractVerifier.verify(String, String[], String[], boolean)"},
};
const size_t kJavaTargetCount = sizeof(kJavaTargets) / sizeof(kJavaTargets[0]);

const AnchorTarget kAnchorTargets[] = {
    // OkHttp's pinner in a minified app: okhttp3.CertificatePinner is gone from the string table, but
    // the message it throws is not. Both generations build it in the method that does the check
    // (check(String, List) in 2.x/3.x, check$okhttp(String, Function0) in 4.x/5.x), and R8 may fuse
    // the message with the text that follows it, hence a prefix.
    {"Certificate pinning failure!", "Ljava/lang/String;", RETURN_VOID, Tier::MAX, SurfaceId::OKHTTP_PINNER,
     "OkHttp CertificatePinner with minified names (found by its failure message)"},
    // Ktor's CIO engine speaks TLS in Kotlin, so no handshake reaches conscrypt. Its trust check, the
    // app's X509TrustManager and any pin inside it included, is one call in the method that reads the
    // server's certificate message; that method also picks the certificate for the key exchange, so it
    // must run. The same method and messages in Ktor 1.x to 3.x.
    {"Server sent no certificate", nullptr, DROP_CALL, Tier::MAX, SurfaceId::BUNDLED_TLS,
     "Ktor CIO TLS: X509TrustManager.checkServerTrusted call (found by the method's error message)",
     "Ljavax/net/ssl/X509TrustManager;", "checkServerTrusted", "([Ljava/security/cert/X509Certificate;Ljava/lang/String;)V"},
};
const size_t kAnchorTargetCount = sizeof(kAnchorTargets) / sizeof(kAnchorTargets[0]);

}  // namespace ph
