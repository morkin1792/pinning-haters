// SPDX-License-Identifier: GPL-3.0-or-later
// pinning-haters — Zygisk-based TLS certificate pinning bypass for Android.
// Copyright (C) 2026 morkin1792 and contributors.
//
// This program is free software: you can redistribute it and/or modify it under the terms of the
// GNU General Public License as published by the Free Software Foundation, either version 3 of the
// License, or (at your option) any later version. This program is distributed WITHOUT ANY WARRANTY;
// see <https://www.gnu.org/licenses/> for details.
#include "conscrypt_chain.h"

#include <jni.h>
#include <string.h>

#include <vector>

#include "../log/log.h"
#include "chain_swap.h"
#include "jni_table.h"
#include "peer_chain.h"
#include "tls_hooks.h"

namespace ph::conscrypt_chain {

namespace {

// NativeCrypto.SSL_get0_peer_certificates(long ssl, NativeSsl holder): each certificate as DER, leaf first.
using PeerCertificates = jobjectArray (*)(JNIEnv*, jclass, jlong, jobject);

// One replacement per copy of the library in the process: the native method gets nothing that tells
// which copy it belongs to.
constexpr size_t MAX_COPIES = 4;
PeerCertificates g_original[MAX_COPIES] = {};
size_t g_copies = 0;

const tls::RealChain* chain_for_leaf(JNIEnv* env, jbyteArray leaf) {
    std::vector<uint8_t> der(static_cast<size_t>(env->GetArrayLength(leaf)));
    env->GetByteArrayRegion(leaf, 0, static_cast<jsize>(der.size()), reinterpret_cast<jbyte*>(der.data()));
    char host[256];
    if (!chain_swap::leaf_dns_name(der.data(), der.size(), host, sizeof(host)) &&
        !chain_swap::leaf_ipv4(der.data(), der.size(), host, sizeof(host)))
        return nullptr;
    // ponytail: the port is not asked for; TLS elsewhere than 443 gets the chain of the same host's 443.
    return tls::real_chain_for(host, 443);
}

jobjectArray real_chain_of(JNIEnv* env, jobjectArray served) {
    if (!served || env->ExceptionCheck() || env->GetArrayLength(served) == 0) return served;
    const auto leaf = static_cast<jbyteArray>(env->GetObjectArrayElement(served, 0));
    if (!leaf) return served;
    const tls::RealChain* real = chain_for_leaf(env, leaf);
    if (!real) return served;
    const auto count = static_cast<jsize>(real->ders.size());
    const jobjectArray out = env->NewObjectArray(count, env->GetObjectClass(leaf), nullptr);
    for (jsize i = 0; out && i < count; i++) {
        const std::string& der = real->ders[static_cast<size_t>(i)];
        const jbyteArray bytes = env->NewByteArray(static_cast<jsize>(der.size()));
        if (!bytes) return nullptr;  // out of memory: the exception is pending
        env->SetByteArrayRegion(bytes, 0, static_cast<jsize>(der.size()), reinterpret_cast<const jbyte*>(der.data()));
        env->SetObjectArrayElement(out, i, bytes);
        env->DeleteLocalRef(bytes);
    }
    return out;
}

template <size_t I>
jobjectArray peer_certificates(JNIEnv* env, jclass cls, jlong ssl, jobject holder) {
    return real_chain_of(env, g_original[I](env, cls, ssl, holder));
}
constexpr PeerCertificates kReplacements[MAX_COPIES] = {&peer_certificates<0>, &peer_certificates<1>,
                                                        &peer_certificates<2>, &peer_certificates<3>};

// The holder's class moves with the package ("com/google/android/gms/org/conscrypt/NativeSsl").
constexpr char kEnd[] = "/NativeSsl;)[[B";
bool is_peer_certificates(const char* name, const char* signature) {
    const size_t len = strlen(signature);
    constexpr size_t kEndLen = sizeof(kEnd) - 1;
    return strcmp(name, "SSL_get0_peer_certificates") == 0 && strncmp(signature, "(JL", 3) == 0 && len > kEndLen &&
           strcmp(signature + len - kEndLen, kEnd) == 0;
}

}  // namespace

void** locate_slot(const got::Library& lib) { return jni_table::find_method(lib, is_peer_certificates); }

PatternResult install(const got::Library& lib) {
    // Not the method's name: that is also a BoringSSL function, which other libraries mention.
    if (!got::segments_contain(lib, kEnd)) return PatternResult::ABSENT;
    void** slot = locate_slot(lib);
    if (slot && got::is_hooked(slot)) return PatternResult::APPLIED;
    if (!slot || g_copies == MAX_COPIES) return PatternResult::FAILED;
    g_original[g_copies] = reinterpret_cast<PeerCertificates>(*slot);
    return got::hook_slot(lib, slot, reinterpret_cast<void*>(kReplacements[g_copies++])) ? PatternResult::APPLIED
                                                                                         : PatternResult::FAILED;
}

}  // namespace ph::conscrypt_chain
