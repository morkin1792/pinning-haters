// SPDX-License-Identifier: GPL-3.0-or-later
// pinning-haters — Zygisk-based TLS certificate pinning bypass for Android.
// Copyright (C) 2026 morkin1792 and contributors.
//
// This program is free software: you can redistribute it and/or modify it under the terms of the
// GNU General Public License as published by the Free Software Foundation, either version 3 of the
// License, or (at your option) any later version. This program is distributed WITHOUT ANY WARRANTY;
// see <https://www.gnu.org/licenses/> for details.
#include "../art/aot_fallback.h"
#include "../dex/dex_intercept.h"
#include "../tls/boringssl_table.h"
#include "../tls/conscrypt_chain.h"
#include "../tls/go_tls.h"
#include "../tls/http_engine.h"
#include "../tls/mbedtls_static.h"
#include "../tls/mono_btls.h"
#include "../tls/openssl_table.h"
#include "../tls/rust_roots.h"
#include "../tls/rust_verifier.h"
#include "../tls/tls_hooks.h"
#include "../tls/unity_il2cpp.h"
#include "hook_manager.h"
#include "targets.h"

// Categories B and C, plus the ART-side contracts the DEX path rests on. The hook manager installs
// the quietest listed style that resolves and the tier permits; everything else becomes a coverage
// line. '|' in consumer_library is an ordered candidate list — every candidate with the edge is
// hooked, which is how per-Android-version library moves are absorbed without code changes.
namespace ph {

using enum HookStyle;

#define FN(f) reinterpret_cast<void*>(&f)

const NativeTarget kNativeTargets[] = {
    // ---- ART contracts (Phase 0.5). Verified by tools/check_elf_contracts.sh against real libraries. ----
    {"libz.so", "adler32", "libdexfile.so", FN(dexi::adler32_hook), &dexi::orig_adler32, GOT_IN_CONSUMER, Tier::MAX,
     SurfaceId::JAVA_DEX, "DexFileVerifier::CheckHeader checksum: patch-at-verify choke point"},
    // Deferred loads. Every dlopen in the process — System.loadLibrary through libnativeloader,
    // Dart FFI through libflutter.so, SDK loaders, packers, libc — ends in libdl.so's wrappers,
    // which call the linker through libdl's own import slots. Two slots in one system library
    // cover all of them, and no app-private GOT is touched: protection SDKs check their own
    // .got.plt against .rela.plt and kill the app when a slot points outside libdl.
    {"ld-android.so", "__loader_dlopen", "libdl.so", FN(hooks::loader_dlopen_hook), &hooks::orig_loader_dlopen,
     GOT_IN_CONSUMER, Tier::MAX, SurfaceId::DEFERRED_LOAD, "every dlopen → re-evaluate native targets", nullptr, nullptr,
     false, true},
    {"ld-android.so", "__loader_android_dlopen_ext", "libdl.so", FN(hooks::loader_android_dlopen_ext_hook),
     &hooks::orig_loader_android_dlopen_ext, GOT_IN_CONSUMER, Tier::MAX, SurfaceId::DEFERRED_LOAD,
     "every android_dlopen_ext (System.loadLibrary included) → re-evaluate native targets", nullptr, nullptr, false,
     true},
    // vdex/odex probe fallback (aot.stat_hook_fallback). GOT writes in ART libraries, never libc.
    // API 34 imports: libartbase {stat, open, __open_2, access}, libart {stat, open, access};
    // fstatat/openat are kept as candidates for future ART releases.
    {"libc.so", "stat", "libartbase.so|libart.so|libdexfile.so", FN(aot::stat_hook), &aot::orig_stat, GOT_IN_CONSUMER,
     Tier::MAX, SurfaceId::AOT, "OS::FileExists on oat artifacts → ENOENT"},
    {"libc.so", "fstatat", "libartbase.so|libart.so|libdexfile.so", FN(aot::fstatat_hook), &aot::orig_fstatat,
     GOT_IN_CONSUMER, Tier::MAX, SurfaceId::AOT, "fstatat on oat artifacts → ENOENT"},
    {"libc.so", "open", "libartbase.so|libart.so|libdexfile.so", FN(aot::open_hook), &aot::orig_open, GOT_IN_CONSUMER,
     Tier::MAX, SurfaceId::AOT, "open on oat artifacts → ENOENT"},
    {"libc.so", "__open_2", "libartbase.so|libart.so|libdexfile.so", FN(aot::open_2_hook), &aot::orig_open_2,
     GOT_IN_CONSUMER, Tier::MAX, SurfaceId::AOT, "FORTIFY open on oat artifacts → ENOENT"},
    {"libc.so", "openat", "libartbase.so|libart.so|libdexfile.so", FN(aot::openat_hook), &aot::orig_openat,
     GOT_IN_CONSUMER, Tier::MAX, SurfaceId::AOT, "openat on oat artifacts → ENOENT"},
    {"libc.so", "access", "libartbase.so|libart.so|libdexfile.so", FN(aot::access_hook), &aot::orig_access,
     GOT_IN_CONSUMER, Tier::MAX, SurfaceId::AOT, "access on oat artifacts → ENOENT"},

    // ---- B1: platform TLS. conscrypt APEX libjavacrypto.so → libssl.so. Wrap, never replace. ----
    {"libssl.so", "SSL_set_custom_verify", "libjavacrypto.so", FN(tls::conscrypt_ssl_set_custom_verify),
     &tls::orig_conscrypt_ssl_set_custom_verify, GOT_IN_CONSUMER, Tier::MAX, SurfaceId::PLATFORM_TLS,
     "conscrypt NativeCrypto.SSL_set_verify → cert_verify_callback (wrapped)"},
    {"libssl.so", "SSL_CTX_set_custom_verify", "libjavacrypto.so", FN(tls::conscrypt_ctx_set_custom_verify),
     &tls::orig_conscrypt_ctx_set_custom_verify, GOT_IN_CONSUMER, Tier::MAX, SurfaceId::PLATFORM_TLS,
     "conscrypt SSL_CTX-level verify callback (wrapped)"},
    // Mutual TLS: where conscrypt gives BoringSSL the client certificate and its key. Wrapped to tell
    // the user a client certificate is in play and, with export_client_cert, to save it for the proxy.
    {"libssl.so", "SSL_set_chain_and_key", "libjavacrypto.so", FN(tls::conscrypt_set_chain_and_key),
     &tls::orig_conscrypt_set_chain_and_key, GOT_IN_CONSUMER, Tier::MAX, SurfaceId::CLIENT_CERT,
     "conscrypt client certificate and key (noted; exported on request)", nullptr, nullptr, true},
    // Android 17+: conscrypt can encrypt the server name with a key published in DNS. The proxy cannot
    // read it, so the setting is accepted and forgotten. HttpEngine, Cronet and WebView need no row:
    // they retry without it on their own.
    {"libssl.so", "SSL_set1_ech_config_list", "libjavacrypto.so", FN(tls::conscrypt_set1_ech_config_list),
     &tls::orig_conscrypt_set1_ech_config_list, GOT_IN_CONSUMER, Tier::MAX, SurfaceId::PLATFORM_TLS,
     "conscrypt encrypted client hello config → dropped", nullptr, nullptr, true},
    // real_chain (opt-in per package): the peer chain conscrypt reads, for its TrustManager callback
    // and for SSLSession.getPeerCertificates(), is the real server's. See tls/peer_chain.cpp.
    {"libssl.so", "SSL_get0_peer_certificates", "libjavacrypto.so", FN(tls::conscrypt_get0_peer_certificates),
     &tls::orig_conscrypt_get0_peer_certificates, GOT_IN_CONSUMER, Tier::MAX, SurfaceId::PEER_CHAIN,
     "conscrypt peer chain → the real server's chain (companion-fetched)"},
    // WebView hands the app its certificate as bytes, which this import parses. See tls/webview_cert.cpp.
    {"libcrypto.so", "d2i_X509_bio", "libjavacrypto.so", FN(tls::conscrypt_d2i_x509_bio),
     &tls::orig_conscrypt_d2i_x509_bio, GOT_IN_CONSUMER, Tier::MAX, SurfaceId::PEER_CHAIN,
     "WebView.getCertificate() → the real server's certificate", nullptr, nullptr, true},

    // ---- B2: app-bundled BoringSSL/OpenSSL with exported symbols. Slot in the CALLING library
    //      (libcurl, grpc, qt, the app's own code), provider text untouched. nullptr consumer =
    //      every app-private library importing the symbol, now and after each deferred load. ----
    {"libssl.so", "SSL_CTX_set_verify", nullptr, FN(tls::ssl_ctx_set_verify), &tls::orig_ssl_ctx_set_verify,
     GOT_IN_CONSUMER, Tier::MAX, SurfaceId::BUNDLED_TLS, "SSL_CTX_set_verify → SSL_VERIFY_NONE"},
    {"libssl.so", "SSL_set_verify", nullptr, FN(tls::ssl_set_verify), &tls::orig_ssl_set_verify, GOT_IN_CONSUMER,
     Tier::MAX, SurfaceId::BUNDLED_TLS, "SSL_set_verify → SSL_VERIFY_NONE"},
    {"libssl.so", "SSL_CTX_set_custom_verify", nullptr, FN(tls::ssl_ctx_set_custom_verify),
     &tls::orig_ssl_ctx_set_custom_verify, GOT_IN_CONSUMER, Tier::MAX, SurfaceId::BUNDLED_TLS,
     "SSL_CTX_set_custom_verify → always ok"},
    {"libssl.so", "SSL_set_custom_verify", nullptr, FN(tls::ssl_set_custom_verify), &tls::orig_ssl_set_custom_verify,
     GOT_IN_CONSUMER, Tier::MAX, SurfaceId::BUNDLED_TLS, "SSL_set_custom_verify → always ok"},
    {"libssl.so", "SSL_CTX_set_cert_verify_callback", nullptr, FN(tls::ssl_ctx_set_cert_verify_callback),
     &tls::orig_ssl_ctx_set_cert_verify_callback, GOT_IN_CONSUMER, Tier::MAX, SurfaceId::BUNDLED_TLS,
     "SSL_CTX_set_cert_verify_callback → always 1"},
    {"libssl.so", "SSL_get_verify_result", nullptr, FN(tls::ssl_get_verify_result), &tls::orig_ssl_get_verify_result,
     GOT_IN_CONSUMER, Tier::MAX, SurfaceId::BUNDLED_TLS, "SSL_get_verify_result → X509_V_OK"},
    // libssl's own chain verification calls into libcrypto: a cross-library edge inside the bundle.
    {"libcrypto.so", "X509_verify_cert", nullptr, FN(tls::x509_verify_cert), &tls::orig_x509_verify_cert,
     GOT_IN_CONSUMER, Tier::MAX, SurfaceId::BUNDLED_TLS, "X509_verify_cert → 1"},
    // A libcurl shipped as its own library. One linked into the caller has no such edge.
    {"libcurl.so", "curl_easy_setopt", nullptr, FN(tls::curl_easy_setopt), &tls::orig_curl_easy_setopt, GOT_IN_CONSUMER,
     Tier::MAX, SurfaceId::BUNDLED_TLS, "libcurl pinned public key option → dropped", nullptr, nullptr, true},
    {"libmbedtls.so", "mbedtls_ssl_setup", nullptr, FN(tls::mbedtls_ssl_setup), &tls::orig_mbedtls_ssl_setup,
     GOT_IN_CONSUMER, Tier::MAX, SurfaceId::BUNDLED_TLS, "mbedTLS connection setup → certificate problems ignored"},
    {"libmbedtls.so", "mbedtls_ssl_set_verify", nullptr, FN(tls::mbedtls_ssl_set_verify),
     &tls::orig_mbedtls_ssl_set_verify, GOT_IN_CONSUMER, Tier::MAX, SurfaceId::BUNDLED_TLS,
     "mbedTLS per-connection verify callback → certificate problems ignored"},
    {"libwolfssl.so", "wolfSSL_new", nullptr, FN(tls::wolfssl_new), &tls::orig_wolfssl_new, GOT_IN_CONSUMER, Tier::MAX,
     SurfaceId::BUNDLED_TLS, "wolfSSL_new → SSL_VERIFY_NONE"},
    {"libwolfssl.so", "wolfSSL_set_verify", nullptr, FN(tls::wolfssl_set_verify), &tls::orig_wolfssl_set_verify,
     GOT_IN_CONSUMER, Tier::MAX, SurfaceId::BUNDLED_TLS, "wolfSSL_set_verify → SSL_VERIFY_NONE"},
    {"libwolfssl.so", "wolfSSL_get_verify_result", nullptr, FN(tls::ssl_get_verify_result),
     &tls::orig_wolfssl_get_verify_result, GOT_IN_CONSUMER, Tier::MAX, SurfaceId::BUNDLED_TLS,
     "wolfSSL_get_verify_result → X509_V_OK"},

    // real_chain for app-bundled TLS with exported symbols: the getters a native pin check calls
    // after the handshake (libcurl's pinned public key, an app's own comparison). Same slots, same
    // primitive as the rows above; the replacements return X509 objects parsed from the real chain by
    // the provider's own d2i_X509. See tls/bundled_chain.cpp.
#define CHAIN_ROW(sym, fn, what)                                                                             \
    {"libssl.so", sym, nullptr, FN(tls::fn), &tls::orig_##fn, GOT_IN_CONSUMER, Tier::MAX, SurfaceId::PEER_CHAIN, \
     "bundled TLS " what " → the real server's", nullptr, nullptr, true}
    CHAIN_ROW("SSL_get_peer_certificate", bundled_get_peer_certificate, "peer certificate"),
    CHAIN_ROW("SSL_get1_peer_certificate", bundled_get1_peer_certificate, "peer certificate (OpenSSL 3)"),
    CHAIN_ROW("SSL_get0_peer_certificate", bundled_get0_peer_certificate, "borrowed peer certificate (OpenSSL 3)"),
    CHAIN_ROW("SSL_get_peer_cert_chain", bundled_get_peer_cert_chain, "peer chain"),
    CHAIN_ROW("SSL_get0_verified_chain", bundled_get0_verified_chain, "verified chain"),
#undef CHAIN_ROW
    // The same for a Conscrypt the app brings along, whose BoringSSL is linked in: one native method in the
    // library's registration table, whatever the file is called. Its chain check is patched in the DEX.
    // tls/conscrypt_chain.h.
    {"<app-private library>", "NativeCrypto.SSL_get0_peer_certificates", nullptr, nullptr, nullptr, PATTERN, Tier::MAX,
     SurfaceId::PEER_CHAIN, "bundled Conscrypt peer chain → the real server's (JNI registration table)",
     &conscrypt_chain::install, PH_CHROMIUM_LIBS "|libflutter.so"},

    // ---- C: no symbol to resolve. The locator finds BoringSSL's ssl_crypto_x509_method table and
    //      the write is a RELRO pointer swap: a data page in an app-private library, the same class
    //      as the bundled-TLS GOT edges above, so it is `max` (owner decision, 2026-10-25). The
    //      named entry claims libflutter.so for the `flutter` ladder line; the wildcard one covers
    //      every other app-private library with a static BoringSSL (WebRTC, OpenTok, curl builds). ----
    {"libflutter.so", "ssl_crypto_x509_session_verify_cert_chain", "libflutter.so", nullptr, nullptr, PATTERN, Tier::MAX,
     SurfaceId::FLUTTER, "Flutter's hidden-visibility BoringSSL chain verification (x509 method table)",
     &boringssl_table::install},
    {"<app-private library>", "ssl_crypto_x509_session_verify_cert_chain", nullptr, nullptr, nullptr, PATTERN, Tier::MAX,
     SurfaceId::STATIC_BORINGSSL, "statically linked BoringSSL in an app-private library (x509 method table)",
     &boringssl_table::install, PH_CHROMIUM_LIBS},
    // Statically linked OpenSSL: no x509 method table, but the SSL_METHOD the handshake runs through
    // is a RELRO table too; its ssl_connect member is swapped for a wrapper that relaxes the verify
    // mode around the real connect. Found through the library's exports, so a hidden-visibility
    // build reports pattern_not_found. Same primitive class as the row above.
    {"<app-private library>", "ssl_connect", nullptr, nullptr, nullptr, PATTERN, Tier::MAX, SurfaceId::STATIC_OPENSSL,
     "statically linked OpenSSL in an app-private library (SSL_METHOD table)", &openssl_table::install,
     PH_CHROMIUM_LIBS "|libflutter.so"},
    // mbedTLS linked in with hidden symbols: the function that allocates a public key, in RELRO tables, runs
    // right before the check, and finds the connection to set the verify callback on. Unity's own copy hands
    // the verdict to C#, which the rows further down take care of. tls/mbedtls_static.h.
    {"<app-private library>", "mbedtls_pk_info_t.ctx_alloc_func", nullptr, nullptr, nullptr, PATTERN, Tier::MAX,
     SurfaceId::BUNDLED_TLS, "statically linked mbedTLS in an app-private library (public key tables)", &mbedtls_static::install,
     PH_CHROMIUM_LIBS "|libflutter.so|libunity.so"},
    // Rust: the public root list compiled into the library. One entry per proxy CA is pointed at that CA,
    // RELRO data again, and the library's verifier runs unchanged. tls/rust_roots.h.
    {"<app-private library>", "webpki roots", nullptr, nullptr, nullptr, PATTERN, Tier::MAX, SurfaceId::RUST_TLS,
     "rustls with a built-in public root list (the proxy's CA takes the place of one entry)", &rust_roots::install,
     PH_CHROMIUM_LIBS "|libflutter.so"},
    // Rust again: whatever checks the server's certificate, a pin written in Rust included, runs unchanged and is
    // shown the real chain. Function pointers of rustls' verifier trait in RELRO. tls/rust_verifier.h.
    {"<app-private library>", "rustls ServerCertVerifier", nullptr, nullptr, nullptr, PATTERN, Tier::MAX,
     SurfaceId::RUST_TLS, "rustls verifiers → the real server's chain", &rust_verifier::install, PH_CHROMIUM_LIBS "|libflutter.so"},
    // Go: its verifier and any pin written in Go run unchanged and are shown the real chain. Function pointers
    // in RELRO, found through Go's own table of functions. tls/go_tls.h.
    {"<app-private library>", "crypto/tls handshake messages", nullptr, nullptr, nullptr, PATTERN, Tier::MAX,
     SurfaceId::GO_TLS, "Go crypto/tls → the real server's chain", &go_tls::install, PH_CHROMIUM_LIBS "|libflutter.so"},
    // Xamarin.Android's own TLS: how C# registers its verify callback. The slots are in the Mono runtime,
    // taken when this library is loaded. tls/mono_btls.h.
    {"libmono-btls-shared.so", "mono_btls_ssl_ctx_set_cert_verify_callback", "libmono-btls-shared.so", nullptr, nullptr,
     PATTERN, Tier::MAX, SurfaceId::XAMARIN_MONO, "Mono's BoringSSL verify callback (dlsym slot of the Mono runtime)",
     &mono_btls::install},
    // Unity IL2CPP: every CertificateHandler's verdict goes through one MethodInfo of the base class;
    // its code pointer (heap data) is swapped once the runtime is up. tls/unity_il2cpp.h.
    {"libil2cpp.so", "CertificateHandler.ValidateCertificateNative", "libil2cpp.so", nullptr, nullptr, PATTERN, Tier::MAX,
     SurfaceId::UNITY_IL2CPP, "Unity C# CertificateHandler (IL2CPP MethodInfo code pointer)", &unity_il2cpp::install},
    // UnityWebRequest's trust check: curl inside libunity asks through a table that only exists once it is
    // used, so the first connection looks for it.
    {"libc.so", "connect", "libunity.so", FN(unity_il2cpp::connect_hook), &unity_il2cpp::orig_connect, GOT_IN_CONSUMER,
     Tier::MAX, SurfaceId::UNITY_IL2CPP, "UnityWebRequest trust check (UnityTls table, found at the first connection)",
     nullptr, nullptr, true},
    // HttpEngine, the Cronet inside Android: its pins arrive through one native method, whose entry in the
    // library's JNI registration table (RELRO) is swapped before the library registers it. The trust
    // part runs once at start-up through JNI. The file name changed with the module's versions.
    {"libhttpengine.so", "CronetUrlRequestContext.addPkp", "libhttpengine.so|libmainlinecronet.*|libcronet.*", nullptr,
     nullptr, PATTERN, Tier::MAX, SurfaceId::HTTP_ENGINE, "HttpEngine public key pins (JNI registration table)",
     &http_engine::install},
    // The same method in the Cronet an app ships or gets from Google Play Services, under any file name
    // that still says cronet.
    {"libcronet.*", "CronetUrlRequestContext.addPkp", "*cronet*", nullptr, nullptr, PATTERN, Tier::MAX, SurfaceId::CRONET,
     "Cronet public key pins (JNI registration table)", &http_engine::install_app_cronet},
};
const size_t kNativeTargetCount = sizeof(kNativeTargets) / sizeof(kNativeTargets[0]);

#undef FN

// Presence-only. A trailing '*' matches a prefix (versioned library names).
const RuntimeMarker kRuntimeMarkers[] = {
    {"libapp.so", SurfaceId::DART_PINNING, Tier::COMPAT,
     "Dart AOT snapshot; a pure-Dart peerCertificate comparison would live here and no hook reaches it: set real_chain for the package. Plugin-based checks (http_certificate_pinning, ssl_pinning_plugin) are Java and are patched when present"},
    // Stacks that live in a library named after the app, found by a string they always carry.
    {"<app-private library>", SurfaceId::GO_TLS, Tier::COMPAT,
     "Go crypto/tls of a release older than 1.18, or renamed by an obfuscator: trust_proxy_ca makes it accept the proxy, a pin written in Go stays",
     "crypto/tls: "},
    {"<app-private library>", SurfaceId::RUST_TLS, Tier::COMPAT,
     "rustls of a release the verifier tables are not known for (0.20 to 0.23 are): if it reads the system CA folder trust_proxy_ca makes it accept the proxy, a pin written in Rust stays",
     "/rustls-"},
};
const size_t kRuntimeMarkerCount = sizeof(kRuntimeMarkers) / sizeof(kRuntimeMarkers[0]);

}  // namespace ph
