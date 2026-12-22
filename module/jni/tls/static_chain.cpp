// SPDX-License-Identifier: GPL-3.0-or-later
// pinning-haters — Zygisk-based TLS certificate pinning bypass for Android.
// Copyright (C) 2026 morkin1792 and contributors.
//
// This program is free software: you can redistribute it and/or modify it under the terms of the
// GNU General Public License as published by the Free Software Foundation, either version 3 of the
// License, or (at your option) any later version. This program is distributed WITHOUT ANY WARRANTY;
// see <https://www.gnu.org/licenses/> for details.
#include <pthread.h>

#include <map>
#include <string>

#include "../log/log.h"
#include "boringssl_table.h"
#include "chain_swap.h"
#include "peer_chain.h"
#include "tls_hooks.h"

// real_chain for a statically linked BoringSSL (dart:io in libflutter.so, WebRTC, private curl
// builds). BoringSSL keeps the peer's chain twice in the session: raw (`certs`) and parsed
// (`x509_peer`, `x509_chain`). The parsed copy is what SSL_get_peer_certificate hands to the
// application (Dart's X509Certificate, so every pure-Dart fingerprint check) and what the chain
// verifier walks. It is produced by one function, SSL_X509_METHOD::session_cache_objects, a member
// of the same RELRO table whose verify member the boringssl_table backend already swaps.
//
// The replacement points `certs` at the real server's chain for the duration of that one call, so
// BoringSSL itself parses the real certificates into the session, then puts the proxy's raw chain
// back. No library function is called by address and no library-owned object is modified beyond
// that one pointer, which is restored. The key exchange is unaffected: the handshake took the
// proxy's public key from the raw chain before this point.
namespace ph::tls {

namespace {
pthread_mutex_t g_lock = PTHREAD_MUTEX_INITIALIZER;
std::map<const RealChain*, void*>* g_stacks = nullptr;  // one hand-built stack per chain, immortal

void* stack_for(const RealChain* chain) {
    pthread_mutex_lock(&g_lock);
    if (!g_stacks) g_stacks = new std::map<const RealChain*, void*>();
    void*& sk = (*g_stacks)[chain];
    if (!sk) sk = chain_swap::make_buffer_stack(chain->ders);
    void* const out = sk;
    pthread_mutex_unlock(&g_lock);
    return out;
}
}  // namespace

bool static_session_cache_objects(void* session) {
    boringssl_table::Entry e;
    if (!boringssl_table::lookup(reinterpret_cast<uintptr_t>(__builtin_return_address(0)), &e) || !e.original_cache) {
        PH_LOGW("[peer_chain] session_cache_objects called from outside every hooked library");
        return false;
    }
    const auto orig = reinterpret_cast<bool (*)(void*)>(e.original_cache);
    void** const slot = chain_swap::find_certs_slot(session, e.table);
    std::string leaf;
    char host[256];
    const auto named = [&] {
        const auto* der = reinterpret_cast<const uint8_t*>(leaf.data());
        return chain_swap::leaf_dns_name(der, leaf.size(), host, sizeof(host)) ||
               chain_swap::leaf_ipv4(der, leaf.size(), host, sizeof(host));
    };
    if (!slot || !chain_swap::leaf_of(*slot, &leaf) || !named()) {
        PH_LOGD("[peer_chain] static BoringSSL session without a readable leaf or name; chain left as served");
        return orig(session);
    }
    // ponytail: the session does not carry the port; a static BoringSSL talking TLS elsewhere than 443
    // gets the chain of the same host's 443.
    const RealChain* real = real_chain_for(host, 443);
    void* const fake = real ? stack_for(real) : nullptr;
    if (!fake) return orig(session);
    void* const served = *slot;
    *slot = fake;
    const bool ok = orig(session);
    *slot = served;
    PH_LOGD("[peer_chain] %s: static BoringSSL parsed the real chain (%zu certificates)%s", host, real->ders.size(),
            ok ? "" : "; session_cache_objects failed");
    return ok;
}

}  // namespace ph::tls
