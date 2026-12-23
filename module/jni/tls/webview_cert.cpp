// SPDX-License-Identifier: GPL-3.0-or-later
// pinning-haters — Zygisk-based TLS certificate pinning bypass for Android.
// Copyright (C) 2026 morkin1792 and contributors.
//
// This program is free software: you can redistribute it and/or modify it under the terms of the
// GNU General Public License as published by the Free Software Foundation, either version 3 of the
// License, or (at your option) any later version. This program is distributed WITHOUT ANY WARRANTY;
// see <https://www.gnu.org/licenses/> for details.
#include <arpa/inet.h>
#include <unistd.h>

#include <string>
#include <vector>

#include "../got/got_hook.h"
#include "../hooks/hook_manager.h"
#include "../log/log.h"
#include "chain_swap.h"
#include "peer_chain.h"
#include "tls_hooks.h"

// real_chain for WebView. Chromium keeps the server's certificate in its own native code, and gives it
// to the app as bytes: WebView.getCertificate() and the SslError of onReceivedSslError both build
// their object with CertificateFactory, which is conscrypt's d2i_X509_bio. That import of
// libjavacrypto.so is hooked, so the bytes in Chromium stay as they are and the app reads the real
// server's certificate.
//
// Chromium's verifier parses the served chain with the same function, and it must keep seeing the
// proxy's certificate: if a real one verified, Chromium would apply its rules for public certificates
// to the proxy's. The two are told apart by thread. Verification runs on worker threads, and an app
// may only call WebView from the main thread. Two more conditions keep every other certificate as
// it is, those the app ships included: Chromium is loaded, and the proxy's CA issued the certificate.
namespace ph::tls {

void* orig_conscrypt_d2i_x509_bio = nullptr;

namespace {

// Everything below runs on the main thread only, so nothing here takes a lock.
struct Crypto {
    void* (*d2i_x509)(void** out, const uint8_t** in, long len);
    int (*i2d_x509)(const void* x509, uint8_t** out);
    void (*x509_free)(void* x509);
    int (*check_issued)(const void* issuer, const void* subject);  // 0: issued by it
};

const Crypto* crypto() {
    static const Crypto c = [] {
        Crypto found{};
        got::Library lib;
        if (!got::library_of(orig_conscrypt_d2i_x509_bio, &lib)) return found;
        found.d2i_x509 = reinterpret_cast<decltype(found.d2i_x509)>(got::find_export(lib, "d2i_X509"));
        found.i2d_x509 = reinterpret_cast<decltype(found.i2d_x509)>(got::find_export(lib, "i2d_X509"));
        found.x509_free = reinterpret_cast<decltype(found.x509_free)>(got::find_export(lib, "X509_free"));
        found.check_issued = reinterpret_cast<decltype(found.check_issued)>(got::find_export(lib, "X509_check_issued"));
        return found;
    }();
    return c.d2i_x509 && c.i2d_x509 && c.x509_free && c.check_issued ? &c : nullptr;
}

void* parse(const Crypto& c, const std::string& der) {
    const auto* in = reinterpret_cast<const uint8_t*>(der.data());
    return c.d2i_x509(nullptr, &in, static_cast<long>(der.size()));
}

bool issued_by_proxy(const Crypto& c, const void* cert) {
    static const std::vector<void*>* const cas = [&c] {  // never freed, so no destructor runs at exit
        auto* parsed = new std::vector<void*>;
        if (const RealChain* list = interception_cas())
            for (const std::string& der : list->ders)
                if (void* ca = parse(c, der)) parsed->push_back(ca);
        return parsed;
    }();
    for (const void* ca : *cas)
        if (c.check_issued(ca, cert) == 0) return true;
    return false;
}

// The certificate the real server has in place of the proxy's `served`; nullptr: leave it.
void* real_leaf(const void* served) {
    const Crypto* const c = crypto();
    const int len = c ? c->i2d_x509(served, nullptr) : 0;
    if (len <= 0) return nullptr;
    std::string der(static_cast<size_t>(len), '\0');
    auto* const bytes = reinterpret_cast<uint8_t*>(der.data());
    uint8_t* end = bytes;
    if (c->i2d_x509(served, &end) != len) return nullptr;
    char host[256];
    if (!chain_swap::leaf_dns_name(bytes, der.size(), host, sizeof(host)) &&
        !chain_swap::leaf_ipv4(bytes, der.size(), host, sizeof(host)))
        return nullptr;
    if (!hooks::library_loaded(PH_CHROMIUM_LIBS) || !issued_by_proxy(*c, served)) return nullptr;
    const RealChain* const real = real_chain_for(host, 443);
    return real ? parse(*c, real->ders[0]) : nullptr;
}

}  // namespace

void* conscrypt_d2i_x509_bio(void* bio, void** out) {
    void* const served = reinterpret_cast<void* (*)(void*, void**)>(orig_conscrypt_d2i_x509_bio)(bio, out);
    if (!served || out || gettid() != getpid()) return served;
    void* const real = real_leaf(served);
    if (!real) return served;
    crypto()->x509_free(served);
    return real;
}

}  // namespace ph::tls
