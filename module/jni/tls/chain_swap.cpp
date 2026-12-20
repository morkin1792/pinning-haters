// SPDX-License-Identifier: GPL-3.0-or-later
// pinning-haters — Zygisk-based TLS certificate pinning bypass for Android.
// Copyright (C) 2026 morkin1792 and contributors.
//
// This program is free software: you can redistribute it and/or modify it under the terms of the
// GNU General Public License as published by the Free Software Foundation, either version 3 of the
// License, or (at your option) any later version. This program is distributed WITHOUT ANY WARRANTY;
// see <https://www.gnu.org/licenses/> for details.
#include "chain_swap.h"

#include <string.h>
#include <sys/uio.h>
#include <unistd.h>

namespace ph::chain_swap {

namespace {

// BoringSSL crypto/stack/stack.c and crypto/pool/internal.h; the leading fields are unchanged since
// CRYPTO_BUFFER was introduced.
struct Stack {
    size_t num;
    void** data;
    int sorted;
    size_t num_alloc;
    void* comp;
};
struct Buffer {
    void* pool;
    const uint8_t* data;
    size_t len;
    uint32_t references;
    int data_is_static;
};
constexpr uint32_t REFCOUNT_SATURATED = 0xffffffff;  // CRYPTO_REFCOUNT_MAX
constexpr size_t SESSION_SCAN = 0x200;                // certs sits near 0x88 in every build seen
constexpr size_t CERT_MIN = 64, CERT_MAX = 16384;

// One TLV at p[0..n): tag, header length and content length. Definite lengths up to 3 bytes only.
bool tlv(const uint8_t* p, size_t n, uint8_t* tag, size_t* hdr, size_t* len) {
    if (n < 2) return false;
    *tag = p[0];
    if (p[1] < 0x80) {
        *hdr = 2;
        *len = p[1];
    } else {
        const size_t k = p[1] & 0x7f;
        if (k == 0 || k > 3 || n < 2 + k) return false;
        size_t v = 0;
        for (size_t i = 0; i < k; i++) v = (v << 8) | p[2 + i];
        *hdr = 2 + k;
        *len = v;
    }
    return *len <= n - *hdr;
}

}  // namespace

bool safe_read(const void* addr, void* out, size_t len) {
    iovec local{out, len};
    iovec remote{const_cast<void*>(addr), len};
    return process_vm_readv(getpid(), &local, 1, &remote, 1, 0) == static_cast<ssize_t>(len);
}

bool leaf_dns_name(const uint8_t* der, size_t len, char* out, size_t out_size) {
    // subjectAltName's OID, then (optionally `critical`) an OCTET STRING wrapping GeneralNames.
    static const uint8_t oid[] = {0x06, 0x03, 0x55, 0x1d, 0x11};
    const auto* at = static_cast<const uint8_t*>(memmem(der, len, oid, sizeof(oid)));
    if (!at) return false;
    const uint8_t* p = at + sizeof(oid);
    size_t left = len - static_cast<size_t>(p - der);
    uint8_t tag;
    size_t hdr, n;
    if (!tlv(p, left, &tag, &hdr, &n)) return false;
    if (tag == 0x01) {  // critical BOOLEAN
        p += hdr + n;
        left -= hdr + n;
        if (!tlv(p, left, &tag, &hdr, &n)) return false;
    }
    if (tag != 0x04) return false;
    p += hdr;
    left = n;
    if (!tlv(p, left, &tag, &hdr, &n) || tag != 0x30) return false;
    p += hdr;
    left = n;
    while (left > 0 && tlv(p, left, &tag, &hdr, &n)) {
        // [2] dNSName. A wildcard names no host (fetching the parent domain could bring back another
        // chain), so the first exact name is taken.
        if (tag == 0x82 && n > 0 && p[hdr] != '*') {
            const char* name = reinterpret_cast<const char*>(p + hdr);
            if (n == 0 || n >= out_size) return false;
            for (size_t i = 0; i < n; i++) {
                const char c = name[i];
                const bool ok = (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '.' ||
                                c == '-' || c == '_';
                if (!ok) return false;
            }
            memcpy(out, name, n);
            out[n] = 0;
            return true;
        }
        p += hdr + n;
        left -= hdr + n;
    }
    return false;
}

void** find_certs_slot(void* session, const void* x509_method) {
    uintptr_t words[SESSION_SCAN / sizeof(uintptr_t)];
    size_t n = sizeof(words);
    // The allocation may end before SESSION_SCAN bytes; a shorter read still covers the field.
    while (n >= 0x100 && !safe_read(session, words, n)) n /= 2;
    if (n < 0x100) return nullptr;
    for (size_t i = 1; i < n / sizeof(uintptr_t); i++)
        if (words[i] == reinterpret_cast<uintptr_t>(x509_method))
            return reinterpret_cast<void**>(static_cast<uint8_t*>(session) + (i - 1) * sizeof(uintptr_t));
    return nullptr;
}

bool leaf_of(const void* stack, std::string* der) {
    Stack sk;
    void* first;
    Buffer buf;
    if (!stack || !safe_read(stack, &sk, sizeof(sk)) || sk.num == 0 || sk.num > 16 || sk.num > sk.num_alloc) return false;
    if (!safe_read(sk.data, &first, sizeof(first)) || !safe_read(first, &buf, sizeof(buf))) return false;
    if (buf.len < CERT_MIN || buf.len > CERT_MAX) return false;
    der->resize(buf.len);
    if (!safe_read(buf.data, der->data(), buf.len)) return false;
    uint8_t tag;
    size_t hdr, n;
    const auto* p = reinterpret_cast<const uint8_t*>(der->data());
    return tlv(p, buf.len, &tag, &hdr, &n) && tag == 0x30 && hdr + n == buf.len;
}

void* make_buffer_stack(const std::vector<std::string>& ders) {
    if (ders.empty()) return nullptr;
    auto* sk = new Stack{ders.size(), new void*[ders.size()], 0, ders.size(), nullptr};
    for (size_t i = 0; i < ders.size(); i++)
        sk->data[i] = new Buffer{nullptr, reinterpret_cast<const uint8_t*>(ders[i].data()), ders[i].size(),
                                 REFCOUNT_SATURATED, 1};
    return sk;
}

}  // namespace ph::chain_swap
