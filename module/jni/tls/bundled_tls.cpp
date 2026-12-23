// SPDX-License-Identifier: GPL-3.0-or-later
// pinning-haters — Zygisk-based TLS certificate pinning bypass for Android.
// Copyright (C) 2026 morkin1792 and contributors.
//
// This program is free software: you can redistribute it and/or modify it under the terms of the
// GNU General Public License as published by the Free Software Foundation, either version 3 of the
// License, or (at your option) any later version. This program is distributed WITHOUT ANY WARRANTY;
// see <https://www.gnu.org/licenses/> for details.
#include "tls_hooks.h"

#include "../got/got_hook.h"
#include "../log/log.h"

// App-bundled BoringSSL/OpenSSL. These replace verification outright: unlike conscrypt there is no
// single well-known callback to wrap, and the consumer (libcurl, grpc, cronet, ...) is app code
// that cannot observe the difference from inside the handshake. Installed via the GOT slot of the
// *calling* library, so the provider's text is untouched.
namespace ph::tls {

void* orig_ssl_ctx_set_verify = nullptr;
void* orig_ssl_set_verify = nullptr;
void* orig_ssl_ctx_set_custom_verify = nullptr;
void* orig_ssl_set_custom_verify = nullptr;
void* orig_ssl_ctx_set_cert_verify_callback = nullptr;
void* orig_ssl_get_verify_result = nullptr;
void* orig_x509_verify_cert = nullptr;
void* orig_curl_easy_setopt = nullptr;
void* orig_mbedtls_ssl_setup = nullptr;
void* orig_mbedtls_ssl_set_verify = nullptr;
void* orig_wolfssl_new = nullptr;
void* orig_wolfssl_set_verify = nullptr;
void* orig_wolfssl_get_verify_result = nullptr;

namespace {
ssl_verify_result_t always_ok(void*, uint8_t*) { return ssl_verify_ok; }
int always_one(void*, void*) { return 1; }

// Called for each certificate of the chain with the problems found so far; the ones left over decide.
int mbedtls_no_problem(void*, void*, int, uint32_t* flags) {
    *flags = 0;
    return 0;
}

// Another export of the library `original` lives in: the app may not import it.
uintptr_t sibling(void* original, const char* name) {
    got::Library lib;
    return got::library_of(original, &lib) ? got::find_export(lib, name) : 0;
}

// curl/curl.h; option numbers are part of libcurl's ABI and never change.
constexpr int CURLOPT_PINNEDPUBLICKEY = 10230;
constexpr int CURLOPT_PROXY_PINNEDPUBLICKEY = 10263;
}  // namespace

void ssl_ctx_set_verify(void* ctx, int, verify_cb) {
    PH_LOGD("[bundled_tls] SSL_CTX_set_verify → SSL_VERIFY_NONE");
    reinterpret_cast<void (*)(void*, int, verify_cb)>(orig_ssl_ctx_set_verify)(ctx, SSL_VERIFY_NONE, nullptr);
}
void ssl_set_verify(void* ssl, int, verify_cb) {
    PH_LOGD("[bundled_tls] SSL_set_verify → SSL_VERIFY_NONE");
    reinterpret_cast<void (*)(void*, int, verify_cb)>(orig_ssl_set_verify)(ssl, SSL_VERIFY_NONE, nullptr);
}
void ssl_ctx_set_custom_verify(void* ctx, int mode, custom_verify_cb) {
    PH_LOGD("[bundled_tls] SSL_CTX_set_custom_verify → always ok");
    reinterpret_cast<void (*)(void*, int, custom_verify_cb)>(orig_ssl_ctx_set_custom_verify)(ctx, mode, always_ok);
}
void ssl_set_custom_verify(void* ssl, int mode, custom_verify_cb) {
    PH_LOGD("[bundled_tls] SSL_set_custom_verify → always ok");
    reinterpret_cast<void (*)(void*, int, custom_verify_cb)>(orig_ssl_set_custom_verify)(ssl, mode, always_ok);
}
void ssl_ctx_set_cert_verify_callback(void* ctx, cert_verify_cb, void* arg) {
    PH_LOGD("[bundled_tls] SSL_CTX_set_cert_verify_callback → always 1");
    reinterpret_cast<void (*)(void*, cert_verify_cb, void*)>(orig_ssl_ctx_set_cert_verify_callback)(ctx, always_one, arg);
}
long ssl_get_verify_result(const void*) {
    return 0;  // X509_V_OK
}
int x509_verify_cert(void*) {
    return 1;
}
// Variadic in curl.h, and always called with one value (a pointer, a long or a curl_off_t). arm64
// Android passes that value in x2 whether or not the callee is variadic, so it goes through as is.
int curl_easy_setopt(void* handle, int option, void* value) {
    if (option == CURLOPT_PINNEDPUBLICKEY || option == CURLOPT_PROXY_PINNEDPUBLICKEY) {
        PH_LOGD("[bundled_tls] libcurl pinned public key dropped");
        return 0;  // CURLE_OK
    }
    return reinterpret_cast<int (*)(void*, int, void*)>(orig_curl_easy_setopt)(handle, option, value);
}

// Binds a finished configuration to a connection, so the verify callback set here is the last word,
// whether the app set a stricter mode, a callback of its own (a pin) or nothing. The "no
// verification" mode is not enough: mbedTLS 3.6.0 ignores it in TLS 1.3.
int mbedtls_ssl_setup(void* ssl, void* conf) {
    static const auto conf_verify = reinterpret_cast<void (*)(void*, mbedtls_verify_cb, void*)>(
        sibling(orig_mbedtls_ssl_setup, "mbedtls_ssl_conf_verify"));
    if (conf && conf_verify) {
        PH_LOGD("[bundled_tls] mbedtls_ssl_setup → certificate problems ignored");
        conf_verify(conf, mbedtls_no_problem, nullptr);
    }
    return reinterpret_cast<int (*)(void*, void*)>(orig_mbedtls_ssl_setup)(ssl, conf);
}
void mbedtls_ssl_set_verify(void* ssl, mbedtls_verify_cb, void*) {
    reinterpret_cast<void (*)(void*, mbedtls_verify_cb, void*)>(orig_mbedtls_ssl_set_verify)(ssl, mbedtls_no_problem, nullptr);
}

// A connection copies its context's settings here; wolfSSL verifies by default, so an app that never
// asks for it is covered too. This mode also turns the host name check off.
void* wolfssl_new(void* ctx) {
    static const auto set_verify =
        reinterpret_cast<void (*)(void*, int, verify_cb)>(sibling(orig_wolfssl_new, "wolfSSL_set_verify"));
    void* ssl = reinterpret_cast<void* (*)(void*)>(orig_wolfssl_new)(ctx);
    if (ssl && set_verify) {
        PH_LOGD("[bundled_tls] wolfSSL_new → SSL_VERIFY_NONE");
        set_verify(ssl, SSL_VERIFY_NONE, nullptr);
    }
    return ssl;
}
void wolfssl_set_verify(void* ssl, int, verify_cb) {
    reinterpret_cast<void (*)(void*, int, verify_cb)>(orig_wolfssl_set_verify)(ssl, SSL_VERIFY_NONE, nullptr);
}

}  // namespace ph::tls
