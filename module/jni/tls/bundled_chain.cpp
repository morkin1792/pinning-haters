// SPDX-License-Identifier: GPL-3.0-or-later
// pinning-haters — Zygisk-based TLS certificate pinning bypass for Android.
// Copyright (C) 2026 morkin1792 and contributors.
//
// This program is free software: you can redistribute it and/or modify it under the terms of the
// GNU General Public License as published by the Free Software Foundation, either version 3 of the
// License, or (at your option) any later version. This program is distributed WITHOUT ANY WARRANTY;
// see <https://www.gnu.org/licenses/> for details.
#include <arpa/inet.h>
#include <pthread.h>

#include <iterator>
#include <map>
#include <string>
#include <utility>
#include <vector>

#include "../got/got_hook.h"
#include "../log/log.h"
#include "chain_swap.h"
#include "peer_chain.h"
#include "tls_hooks.h"

// real_chain for an OpenSSL/BoringSSL the app ships as shared libraries. Native code that pins by
// hand (libcurl's CURLOPT_PINNEDPUBLICKEY, an app's own comparison) asks libssl for the peer's
// certificate after the handshake, through an import slot in the *calling* library. Those slots are
// rewritten like every other bundled-TLS edge; the replacements return X509 objects parsed from
// the real server's chain. The objects are made by the provider's own d2i_X509, found through the
// provider's exports and imports, so they are native to whichever OpenSSL or BoringSSL build the app
// carries.
//
// A library with OpenSSL linked in has no such slot: libcurl's pin check and the getter it calls are in
// the same file. There the session is corrected instead. Every getter reads two members of SSL_SESSION
// (`peer` and `peer_chain`), so after each finished handshake those two pointers are replaced by
// objects parsed from the real chain. Only heap data changes, and the session owns the new objects as
// it owned the old ones. The handshake itself is over by then, so its key exchange is unaffected.
namespace ph::tls {

void* orig_bundled_get_peer_certificate = nullptr;
void* orig_bundled_get1_peer_certificate = nullptr;
void* orig_bundled_get0_peer_certificate = nullptr;
void* orig_bundled_get_peer_cert_chain = nullptr;
void* orig_bundled_get0_verified_chain = nullptr;

namespace {

constexpr int TLSEXT_NAMETYPE_host_name = 0;

// What a session held before the swap. Another thread may be reading it at that moment (a resumed
// session is shared), so it is freed only when this many more have followed. One ring per library:
// its free functions are then only called while a connection of that library is running.
struct Retired {
    struct {
        void* leaf;
        void* stack;
    } entries[32];
    size_t next;
};

// One bundled TLS build: libssl's getters and the libcrypto it links against.
struct Provider {
    uintptr_t ssl_bias;
    const char* (*get_servername)(const void* ssl, int type);
    int (*get_fd)(const void* ssl);
    void* (*d2i_x509)(void** out, const uint8_t** in, long len);
    int (*i2d_x509)(const void* x509, uint8_t** out);
    void (*x509_free)(void* x509);
    void* (*sk_new_null)();
    size_t (*sk_push)(void* sk, void* p);  // int in OpenSSL, size_t in BoringSSL; the result is not used
    void* (*sk_value)(const void* sk, size_t i);
    // For statically linked OpenSSL only; the other fields serve both.
    void* (*get_session)(const void* ssl);
    void* (*get1_leaf)(const void* ssl);
    void* (*get0_chain)(const void* ssl);
    void (*sk_pop_free)(void* sk, void (*free)(void*));
    Retired* retired;
};
struct Objects {
    void* leaf;   // X509*, borrowed by callers of the get0 getter
    void* stack;  // STACK_OF(X509)*, leaf first
    bool tried;
};

pthread_mutex_t g_lock = PTHREAD_MUTEX_INITIALIZER;
std::vector<Provider*>* g_providers = nullptr;                                       // tiny; never shrinks
std::map<std::pair<const RealChain*, const Provider*>, Objects>* g_objects = nullptr;  // immortal

template <typename F>
void export_of(const got::Library& lib, const char* a, const char* b, F* out) {
    uintptr_t p = got::find_export(lib, a);
    if (!p && b) p = got::find_export(lib, b);
    *out = reinterpret_cast<F>(p);
}

// Called with g_lock held. `getter` is the original of one of the hooked getters: an address
// inside the app's libssl.
const Provider* provider_for(void* getter) {
    got::Library ssl;
    if (!got::library_of(getter, &ssl)) return nullptr;
    if (!g_providers) g_providers = new std::vector<Provider*>();
    for (const Provider* p : *g_providers)
        if (p->ssl_bias == ssl.bias) return p->d2i_x509 ? p : nullptr;
    auto* p = new Provider{};
    p->ssl_bias = ssl.bias;
    p->retired = new Retired{};
    g_providers->push_back(p);  // remembered even when unusable, so the search runs once
    export_of(ssl, "SSL_get_servername", nullptr, &p->get_servername);
    export_of(ssl, "SSL_get_fd", nullptr, &p->get_fd);
    // libcrypto is whichever library libssl takes X509_free from; one library when they are merged.
    got::Library crypto = ssl;
    if (void** slot = got::find_slot(ssl, "X509_free"); slot && *slot) got::library_of(*slot, &crypto);
    export_of(crypto, "X509_free", nullptr, &p->x509_free);
    export_of(crypto, "OPENSSL_sk_new_null", "sk_new_null", &p->sk_new_null);
    export_of(crypto, "OPENSSL_sk_push", "sk_push", &p->sk_push);
    export_of(crypto, "OPENSSL_sk_value", "sk_value", &p->sk_value);
    export_of(crypto, "i2d_X509", nullptr, &p->i2d_x509);
    export_of(ssl, "SSL_get_session", nullptr, &p->get_session);
    export_of(ssl, "SSL_get1_peer_certificate", "SSL_get_peer_certificate", &p->get1_leaf);
    export_of(ssl, "SSL_get_peer_cert_chain", nullptr, &p->get0_chain);
    export_of(crypto, "OPENSSL_sk_pop_free", nullptr, &p->sk_pop_free);
    decltype(p->d2i_x509) d2i;
    export_of(crypto, "d2i_X509", nullptr, &d2i);
    if (p->get_servername && p->x509_free && p->sk_new_null && p->sk_push) p->d2i_x509 = d2i;
    if (!p->d2i_x509) PH_LOGW("[peer_chain] %s: bundled TLS lacks an export the chain swap needs; left as served", ssl.path);
    return p->d2i_x509 ? p : nullptr;
}

void* parse(const Provider& p, const std::string& der) {
    const auto* in = reinterpret_cast<const uint8_t*>(der.data());
    return p.d2i_x509(nullptr, &in, static_cast<long>(der.size()));
}

// A new STACK_OF(X509) that owns its certificates, leaf first.
void* parse_all(const Provider& p, const RealChain& chain) {
    void* const sk = p.sk_new_null();
    for (const std::string& der : chain.ders)
        if (void* x = sk ? parse(p, der) : nullptr) p.sk_push(sk, x);
    return sk;
}

std::string der_of(const Provider& p, const void* x509) {
    const int len = x509 && p.i2d_x509 ? p.i2d_x509(x509, nullptr) : 0;
    if (len <= 0) return {};
    std::string der(static_cast<size_t>(len), '\0');
    auto* end = reinterpret_cast<uint8_t*>(der.data());
    return p.i2d_x509(x509, &end) == len ? der : std::string();
}

// An address the served leaf covers, when it covers one (chain_swap.h, leaf_ipv4).
bool address_of(const Provider& p, const void* leaf, char* out, size_t out_size) {
    const std::string der = der_of(p, leaf);
    return chain_swap::leaf_ipv4(reinterpret_cast<const uint8_t*>(der.data()), der.size(), out, out_size);
}

// The provider and the real chain for this connection, or false: hand back what libssl served.
// `served` is the leaf, or with `stack` the chain.
bool resolve(void* getter, const void* ssl, const void* served, bool stack, const Provider** provider,
             const RealChain** chain) {
    pthread_mutex_lock(&g_lock);
    const Provider* p = provider_for(getter);
    pthread_mutex_unlock(&g_lock);
    if (!p) return false;
    const char* host = p->get_servername(ssl, TLSEXT_NAMETYPE_host_name);
    char address[INET_ADDRSTRLEN];
    if (!host) {
        const void* leaf = !stack ? served : p->sk_value ? p->sk_value(served, 0) : nullptr;
        if (!address_of(*p, leaf, address, sizeof(address))) return false;
        host = address;
    }
    const RealChain* c = real_chain_for(host, peer_port_of_fd(p->get_fd ? p->get_fd(ssl) : -1));
    if (!c) return false;
    *provider = p;
    *chain = c;
    return true;
}

Objects objects_for(const Provider* p, const RealChain* chain) {
    pthread_mutex_lock(&g_lock);
    if (!g_objects) g_objects = new std::map<std::pair<const RealChain*, const Provider*>, Objects>();
    Objects& o = (*g_objects)[{chain, p}];
    if (!o.leaf && !o.tried) {
        o.tried = true;  // a leaf the provider cannot parse is not retried (and its stack not rebuilt)
        o.leaf = parse(*p, chain->ders[0]);
        o.stack = parse_all(*p, *chain);
    }
    const Objects out = o;
    pthread_mutex_unlock(&g_lock);
    return out;
}

using Getter = void* (*)(const void* ssl);

// SSL_get_peer_certificate / SSL_get1_peer_certificate: the caller owns the result.
void* owned_leaf(void* orig, const void* ssl) {
    void* served = reinterpret_cast<Getter>(orig)(ssl);
    const Provider* p;
    const RealChain* chain;
    if (!served || !resolve(orig, ssl, served, false, &p, &chain)) return served;
    void* real = parse(*p, chain->ders[0]);
    if (!real) return served;
    p->x509_free(served);
    PH_LOGD("[peer_chain] bundled TLS: peer certificate replaced by the real leaf");
    return real;
}

// The get0 forms: the caller borrows. `stack` selects the chain over the leaf.
void* borrowed(void* orig, const void* ssl, bool stack) {
    void* served = reinterpret_cast<Getter>(orig)(ssl);
    const Provider* p;
    const RealChain* chain;
    if (!served || !resolve(orig, ssl, served, stack, &p, &chain)) return served;
    const Objects o = objects_for(p, chain);
    void* real = stack ? o.stack : o.leaf;
    return real ? real : served;
}

void retire(const Provider& p, void* leaf, void* stack) {
    pthread_mutex_lock(&g_lock);
    auto& entry = p.retired->entries[p.retired->next++ % std::size(p.retired->entries)];
    std::swap(entry.leaf, leaf);
    std::swap(entry.stack, stack);
    pthread_mutex_unlock(&g_lock);
    if (leaf) p.x509_free(leaf);
    if (stack) p.sk_pop_free(stack, p.x509_free);
}

}  // namespace

void static_openssl_connected(void* inside, void* ssl) {
    pthread_mutex_lock(&g_lock);
    const Provider* p = provider_for(inside);
    pthread_mutex_unlock(&g_lock);
    if (!p || !p->get_session || !p->get1_leaf || !p->get0_chain || !p->sk_pop_free) return;
    void* const session = p->get_session(ssl);
    void* const served = p->get1_leaf(ssl);
    if (!served) return;
    p->x509_free(served);  // the reference just taken; the session keeps its own
    void* const served_stack = p->get0_chain(ssl);
    const RealChain* chain;
    // A resumed session already carries the real chain.
    if (!session || !resolve(inside, ssl, served, false, &p, &chain) || der_of(*p, served) == chain->ders[0]) return;
    constexpr size_t SESSION_SIZE = 0x400;  // `peer` sits near 0x1b0 in 1.1.1 and near 0x2b0 since 3.0
    void** const leaf_slot = chain_swap::find_word(session, SESSION_SIZE, served);
    void** const stack_slot = served_stack ? chain_swap::find_word(session, SESSION_SIZE, served_stack) : nullptr;
    void* const leaf = leaf_slot && (stack_slot || !served_stack) ? parse(*p, chain->ders[0]) : nullptr;
    if (!leaf) {
        PH_LOGW("[peer_chain] static OpenSSL: the session does not have the known layout; chain left as served");
        return;
    }
    __atomic_store_n(leaf_slot, leaf, __ATOMIC_RELEASE);
    if (stack_slot) __atomic_store_n(stack_slot, parse_all(*p, *chain), __ATOMIC_RELEASE);
    retire(*p, served, served_stack);
    PH_LOGD("[peer_chain] static OpenSSL: the session now carries the real chain (%zu certificates)", chain->ders.size());
}

void* bundled_get_peer_certificate(const void* ssl) { return owned_leaf(orig_bundled_get_peer_certificate, ssl); }
void* bundled_get1_peer_certificate(const void* ssl) { return owned_leaf(orig_bundled_get1_peer_certificate, ssl); }
void* bundled_get0_peer_certificate(const void* ssl) { return borrowed(orig_bundled_get0_peer_certificate, ssl, false); }
void* bundled_get_peer_cert_chain(const void* ssl) { return borrowed(orig_bundled_get_peer_cert_chain, ssl, true); }
void* bundled_get0_verified_chain(const void* ssl) { return borrowed(orig_bundled_get0_verified_chain, ssl, true); }

}  // namespace ph::tls
