// SPDX-License-Identifier: GPL-3.0-or-later
// pinning-haters — Zygisk-based TLS certificate pinning bypass for Android.
// Copyright (C) 2026 morkin1792 and contributors.
//
// This program is free software: you can redistribute it and/or modify it under the terms of the
// GNU General Public License as published by the Free Software Foundation, either version 3 of the
// License, or (at your option) any later version. This program is distributed WITHOUT ANY WARRANTY;
// see <https://www.gnu.org/licenses/> for details.
#pragma once

#include <stddef.h>
#include <stdint.h>

// Replacement functions for the TLS edges in targets_native.cpp. SSL/SSL_CTX/X509_STORE_CTX are
// opaque here; we never dereference them.
namespace ph::tls {

enum ssl_verify_result_t : int { ssl_verify_ok = 0, ssl_verify_invalid = 1, ssl_verify_retry = 2 };
using custom_verify_cb = ssl_verify_result_t (*)(void* ssl, uint8_t* out_alert);
using verify_cb = int (*)(int preverify_ok, void* x509_store_ctx);
using cert_verify_cb = int (*)(void* x509_store_ctx, void* arg);
constexpr int SSL_VERIFY_NONE = 0;

// --- Platform TLS: conscrypt APEX (libjavacrypto.so → libssl.so). WRAP, never replace. ---
extern void* orig_conscrypt_ssl_set_custom_verify;
extern void* orig_conscrypt_ctx_set_custom_verify;
void conscrypt_ssl_set_custom_verify(void* ssl, int mode, custom_verify_cb cb);
void conscrypt_ctx_set_custom_verify(void* ctx, int mode, custom_verify_cb cb);
// real_chain (tls/peer_chain.cpp): conscrypt's view of the peer becomes the server's real chain.
extern void* orig_conscrypt_get0_peer_certificates;
const void* conscrypt_get0_peer_certificates(const void* ssl);
// The request pipe kept from preAppSpecialize (-1: none), and whether real_chain itself is on; the
// pipe also exists for export_client_cert alone.
void real_chain_init(int request_fd, bool real_chain);
// export_client_cert (tls/client_cert.cpp): conscrypt hands the client certificate and key to
// BoringSSL through SSL_set_chain_and_key. The wrap notes it and, when the package opted in, uploads
// both to the companion.
extern void* orig_conscrypt_set_chain_and_key;
int conscrypt_set_chain_and_key(void* ssl, void* const* certs, size_t num_certs, void* pkey, const void* key_method);
// Encrypted Client Hello (Android 17+): the config list the app got from DNS is dropped, so the
// handshake carries a readable server name. An intercepting proxy has no key for it either way.
extern void* orig_conscrypt_set1_ech_config_list;
int conscrypt_set1_ech_config_list(void* ssl, const uint8_t* ech_config_list, size_t len);
// trust_proxy_ca: asks the companion to put the proxy's CA into the system CA directories of this
// process's mount namespace, and waits for it (a few seconds at most). Logs the outcome.
// `keep_channel`: real_chain or client-certificate export still needs the request pipe afterwards.
void request_proxy_ca(bool keep_channel);
// One message with no reply down the request pipe. false: no channel, or it is gone.
bool channel_upload(uint16_t kind, const char* host, const uint8_t* blob, size_t blob_len);
// The chain the real server presents for `host`, as DER, leaf first; nullptr when the companion has
// none. The first call per host waits for the companion's fetch; the result lives for the process.
struct RealChain;
const RealChain* real_chain_for(const char* host, uint16_t port);
// The CAs that sign the proxy's certificates (its own, or the phone's user CAs), in the same form.
const RealChain* interception_cas();
// real_chain for WebView (tls/webview_cert.cpp): the certificate the app reads from it.
extern void* orig_conscrypt_d2i_x509_bio;
void* conscrypt_d2i_x509_bio(void* bio, void** out);
// real_chain for statically linked BoringSSL: replaces SSL_X509_METHOD::session_cache_objects
// (tls/static_chain.cpp). Installed by the boringssl_table backend next to its verify slot.
bool static_session_cache_objects(void* session);
// real_chain for statically linked OpenSSL (tls/bundled_chain.cpp): after a finished handshake, the
// session's peer certificate and chain become the real server's. `inside` is any address in the
// library. Called by the openssl_table backend.
void static_openssl_connected(void* inside, void* ssl);
// real_chain for an OpenSSL/BoringSSL the app ships as shared libraries (tls/bundled_chain.cpp):
// the certificate getters a native pin check calls, hooked in the calling library.
extern void* orig_bundled_get_peer_certificate;
extern void* orig_bundled_get1_peer_certificate;
extern void* orig_bundled_get0_peer_certificate;
extern void* orig_bundled_get_peer_cert_chain;
extern void* orig_bundled_get0_verified_chain;
void* bundled_get_peer_certificate(const void* ssl);
void* bundled_get1_peer_certificate(const void* ssl);
void* bundled_get0_peer_certificate(const void* ssl);
void* bundled_get_peer_cert_chain(const void* ssl);
void* bundled_get0_verified_chain(const void* ssl);

// --- App-bundled BoringSSL / OpenSSL with exported symbols. ---
extern void* orig_ssl_ctx_set_verify;
extern void* orig_ssl_set_verify;
extern void* orig_ssl_ctx_set_custom_verify;
extern void* orig_ssl_set_custom_verify;
extern void* orig_ssl_ctx_set_cert_verify_callback;
extern void* orig_ssl_get_verify_result;
extern void* orig_x509_verify_cert;
extern void* orig_curl_easy_setopt;
void ssl_ctx_set_verify(void* ctx, int mode, verify_cb cb);
void ssl_set_verify(void* ssl, int mode, verify_cb cb);
void ssl_ctx_set_custom_verify(void* ctx, int mode, custom_verify_cb cb);
void ssl_set_custom_verify(void* ssl, int mode, custom_verify_cb cb);
void ssl_ctx_set_cert_verify_callback(void* ctx, cert_verify_cb cb, void* arg);
long ssl_get_verify_result(const void* ssl);
int x509_verify_cert(void* store_ctx);
// libcurl's pinned public key is libcurl's own comparison, made after the handshake, so none of the
// hooks above reaches it. The option that turns it on is dropped instead.
int curl_easy_setopt(void* handle, int option, void* value);

// --- mbedTLS and wolfSSL shipped as shared libraries, on the call every connection starts with. ---
using mbedtls_verify_cb = int (*)(void* arg, void* crt, int depth, uint32_t* flags);
// Called for each certificate of the chain with the problems found so far; the ones left over decide.
int mbedtls_no_problem(void* arg, void* crt, int depth, uint32_t* flags);
extern void* orig_mbedtls_ssl_setup;
extern void* orig_mbedtls_ssl_set_verify;
extern void* orig_wolfssl_new;
extern void* orig_wolfssl_set_verify;
extern void* orig_wolfssl_get_verify_result;
int mbedtls_ssl_setup(void* ssl, void* conf);
void mbedtls_ssl_set_verify(void* ssl, mbedtls_verify_cb cb, void* arg);
void* wolfssl_new(void* ctx);
void wolfssl_set_verify(void* ssl, int mode, verify_cb cb);

}  // namespace ph::tls
