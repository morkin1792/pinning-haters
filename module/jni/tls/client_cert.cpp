// SPDX-License-Identifier: GPL-3.0-or-later
// pinning-haters — Zygisk-based TLS certificate pinning bypass for Android.
// Copyright (C) 2026 morkin1792 and contributors.
//
// This program is free software: you can redistribute it and/or modify it under the terms of the
// GNU General Public License as published by the Free Software Foundation, either version 3 of the
// License, or (at your option) any later version. This program is distributed WITHOUT ANY WARRANTY;
// see <https://www.gnu.org/licenses/> for details.
#include <pthread.h>
#include <string.h>

#include <set>
#include <string>
#include <vector>

#include "../got/got_hook.h"
#include "../hooks/hook_manager.h"
#include "../ipc.h"
#include "../log/log.h"
#include "tls_hooks.h"

// Mutual TLS. Unpinning lets the proxy stand in for the server; when the server also demands a client
// certificate, the proxy has to present the app's, and it does not have it. conscrypt gives the
// certificate chain and its private key to BoringSSL in one call, SSL_set_chain_and_key, when a
// server asks for one. Wrapping that call shows that a client certificate is in play (the usual
// unexplained reason an unpinned app still gets nothing from the server) and, when the package set
// export_client_cert, uploads chain and key to the companion, which saves them for the proxy.
//
// A key generated in or imported into the Android Keystore never exists in this process: conscrypt
// wraps it in an object whose signing goes back to the keystore, and marshalling it fails. That is
// reported; it cannot be exported by any means.
namespace ph::tls {

void* orig_conscrypt_set_chain_and_key = nullptr;

namespace {

constexpr int TLSEXT_NAMETYPE_host_name = 0;

// BoringSSL's CBB, opaque here: sized generously and zeroed, as CBB_zero would leave it.
struct alignas(16) Cbb {
    uint8_t opaque[128];
};
struct Provider {
    const uint8_t* (*buffer_data)(const void* buf);
    size_t (*buffer_len)(const void* buf);
    int (*marshal_private_key)(Cbb* cbb, const void* pkey);
    int (*cbb_init)(Cbb* cbb, size_t initial_capacity);
    int (*cbb_finish)(Cbb* cbb, uint8_t** out_data, size_t* out_len);
    void (*cbb_cleanup)(Cbb* cbb);
    const char* (*get_servername)(const void* ssl, int type);
    void (*err_clear)();
    void (*openssl_free)(void* p);  // optional
};
Provider g_p{};
bool g_p_ok = false;
pthread_once_t g_p_once = PTHREAD_ONCE_INIT;
pthread_mutex_t g_lock = PTHREAD_MUTEX_INITIALIZER;
std::set<std::string>* g_seen = nullptr;  // leaf DER of every certificate already handled

// The PKCS#8 bytes hold the private key: wiped before the memory goes back (or stays, when this
// libjavacrypto does not import OPENSSL_free).
void forget_key(uint8_t* der, size_t len) {
    memset(der, 0, len);
    if (g_p.openssl_free) g_p.openssl_free(der);
}

template <typename F>
void slot(const got::Library& lib, const char* symbol, F* out) {
    void** s = got::find_slot(lib, symbol);
    *out = reinterpret_cast<F>(s ? __atomic_load_n(s, __ATOMIC_ACQUIRE) : nullptr);
}

// Everything is read from libjavacrypto's own import slots: the functions conscrypt itself calls.
void resolve() {
    got::Library lib;
    if (!got::find_library("libjavacrypto.so", &lib)) return;
    slot(lib, "CRYPTO_BUFFER_data", &g_p.buffer_data);
    slot(lib, "CRYPTO_BUFFER_len", &g_p.buffer_len);
    slot(lib, "EVP_marshal_private_key", &g_p.marshal_private_key);
    slot(lib, "CBB_init", &g_p.cbb_init);
    slot(lib, "CBB_finish", &g_p.cbb_finish);
    slot(lib, "CBB_cleanup", &g_p.cbb_cleanup);
    slot(lib, "SSL_get_servername", &g_p.get_servername);
    slot(lib, "ERR_clear_error", &g_p.err_clear);
    slot(lib, "OPENSSL_free", &g_p.openssl_free);
    g_p_ok = g_p.buffer_data && g_p.buffer_len && g_p.marshal_private_key && g_p.cbb_init && g_p.cbb_finish &&
             g_p.cbb_cleanup;
}

void append(std::vector<uint8_t>* blob, const uint8_t* data, size_t len) {
    const uint32_t n = static_cast<uint32_t>(len);
    blob->insert(blob->end(), reinterpret_cast<const uint8_t*>(&n), reinterpret_cast<const uint8_t*>(&n) + 4);
    blob->insert(blob->end(), data, data + len);
}

void client_cert_presented(void* ssl, void* const* certs, size_t num_certs, void* pkey) {
    pthread_once(&g_p_once, resolve);
    if (!g_p_ok) return;
    const uint8_t* leaf = g_p.buffer_data(certs[0]);
    const size_t leaf_len = g_p.buffer_len(certs[0]);
    if (!leaf || !leaf_len) return;
    pthread_mutex_lock(&g_lock);
    if (!g_seen) g_seen = new std::set<std::string>();
    const bool fresh = g_seen->emplace(reinterpret_cast<const char*>(leaf), leaf_len).second;
    pthread_mutex_unlock(&g_lock);
    if (!fresh) return;  // once per certificate and process

    const char* host = g_p.get_servername ? g_p.get_servername(ssl, TLSEXT_NAMETYPE_host_name) : nullptr;
    // PKCS#8 of the private key, when the key material lives in this process at all.
    std::vector<uint8_t> blob;
    Cbb cbb{};
    uint8_t* der = nullptr;
    size_t der_len = 0;
    bool exportable = false;
    if (g_p.cbb_init(&cbb, 2048)) {
        exportable = g_p.marshal_private_key(&cbb, pkey) == 1 && g_p.cbb_finish(&cbb, &der, &der_len) == 1 && der_len > 0;
        if (!exportable) {
            g_p.cbb_cleanup(&cbb);
            // The failed marshal left entries on this thread's error queue; conscrypt must not find
            // them after a handshake step that, as far as it knows, went well.
            if (g_p.err_clear) g_p.err_clear();
        }
    }
    const bool wanted = hooks::decision_flags() & FLAG_CLIENT_CERT;
    if (!exportable) {
        PH_LOGW("[client_cert] %s: the app presents a client certificate (%zu in the chain) whose private key is not in "
                "the app's memory (Android Keystore or other hardware); it cannot be exported, so a proxy cannot present it",
                host ? host : "?", num_certs);
        return;
    }
    if (!wanted) {
        PH_LOGI("[client_cert] %s: the app presents a client certificate (%zu in the chain); the proxy needs it too. "
                "Set export_client_cert for this package to save it",
                host ? host : "?", num_certs);
        forget_key(der, der_len);
        return;
    }
    append(&blob, der, der_len);
    forget_key(der, der_len);
    for (size_t i = 0; i < num_certs; i++) append(&blob, g_p.buffer_data(certs[i]), g_p.buffer_len(certs[i]));
    const bool sent = channel_upload(ipc::MSG_CLIENT_CERT, host, blob.data(), blob.size());
    // The copy in `blob` held a private key: do not leave it in freed heap.
    memset(blob.data(), 0, blob.size());
    if (sent) PH_LOGI("[client_cert] %s: client certificate and key sent to the companion (client_certs/)", host ? host : "?");
    else PH_LOGW("[client_cert] %s: client certificate found but the companion channel is not available", host ? host : "?");
}

}  // namespace

int conscrypt_set_chain_and_key(void* ssl, void* const* certs, size_t num_certs, void* pkey, const void* key_method) {
    const auto orig = reinterpret_cast<int (*)(void*, void* const*, size_t, void*, const void*)>(orig_conscrypt_set_chain_and_key);
    const int ok = orig(ssl, certs, num_certs, pkey, key_method);
    if (ok == 1 && certs && num_certs && pkey) client_cert_presented(ssl, certs, num_certs, pkey);
    return ok;
}

}  // namespace ph::tls
