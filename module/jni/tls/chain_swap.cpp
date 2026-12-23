// SPDX-License-Identifier: GPL-3.0-or-later
// pinning-haters — Zygisk-based TLS certificate pinning bypass for Android.
// Copyright (C) 2026 morkin1792 and contributors.
//
// This program is free software: you can redistribute it and/or modify it under the terms of the
// GNU General Public License as published by the Free Software Foundation, either version 3 of the
// License, or (at your option) any later version. This program is distributed WITHOUT ANY WARRANTY;
// see <https://www.gnu.org/licenses/> for details.
#include "chain_swap.h"

#include <arpa/inet.h>
#include <ctype.h>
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
constexpr size_t SCAN_MAX = 0x800, SCAN_MIN = 0x100;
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

bool is_name(const Bytes& der) {
    if (!der.len) return false;
    for (size_t off = 0, hdr, n; off < der.len; off += hdr + n) {  // a SET per name component
        uint8_t tag;
        if (!tlv(der.data + off, der.len - off, &tag, &hdr, &n) || tag != 0x31) return false;
    }
    return true;
}

bool is_public_key(const Bytes& der) {
    uint8_t tag;
    size_t hdr, n;
    if (!tlv(der.data, der.len, &tag, &hdr, &n) || tag != 0x30) return false;  // the algorithm
    const size_t off = hdr + n;
    return tlv(der.data + off, der.len - off, &tag, &hdr, &n) && tag == 0x03 && off + hdr + n == der.len;  // the key's bits
}

bool subject_and_key(const Bytes& certificate, Bytes* subject, Bytes* key) {
    uint8_t tag;
    size_t hdr, n;
    const uint8_t* p = certificate.data;
    if (!tlv(p, certificate.len, &tag, &hdr, &n) || tag != 0x30 || hdr + n != certificate.len) return false;
    p += hdr;
    if (!tlv(p, n, &tag, &hdr, &n) || tag != 0x30) return false;  // the part that is signed
    p += hdr;
    size_t left = n;
    // An optional [0] version, then serial, signature algorithm, issuer, validity, subject, key.
    static const uint8_t expected[] = {0x02, 0x30, 0x30, 0x30, 0x30, 0x30};
    Bytes parts[sizeof(expected)];
    for (size_t i = 0; i < sizeof(expected);) {
        if (!tlv(p, left, &tag, &hdr, &n)) return false;
        if (tag == expected[i]) parts[i++] = {p + hdr, n};
        else if (tag != 0xa0 || i != 0) return false;
        p += hdr + n;
        left -= hdr + n;
    }
    if (!is_name(parts[4]) || !is_public_key(parts[5])) return false;
    if (subject) *subject = parts[4];
    if (key) *key = parts[5];
    return true;
}

bool safe_read(const void* addr, void* out, size_t len) {
    iovec local{out, len};
    iovec remote{const_cast<void*>(addr), len};
    return process_vm_readv(getpid(), &local, 1, &remote, 1, 0) == static_cast<ssize_t>(len);
}

namespace {
// Calls visit(tag, content, length) for each GeneralName of the subjectAltName, until it returns true.
template <typename F>
void each_alt_name(const uint8_t* der, size_t len, F&& visit) {
    // subjectAltName's OID, then (optionally `critical`) an OCTET STRING wrapping GeneralNames.
    static const uint8_t oid[] = {0x06, 0x03, 0x55, 0x1d, 0x11};
    const auto* at = static_cast<const uint8_t*>(memmem(der, len, oid, sizeof(oid)));
    if (!at) return;
    const uint8_t* p = at + sizeof(oid);
    size_t left = len - static_cast<size_t>(p - der);
    uint8_t tag;
    size_t hdr, n;
    if (!tlv(p, left, &tag, &hdr, &n)) return;
    if (tag == 0x01) {  // critical BOOLEAN
        p += hdr + n;
        left -= hdr + n;
        if (!tlv(p, left, &tag, &hdr, &n)) return;
    }
    if (tag != 0x04) return;
    p += hdr;
    left = n;
    if (!tlv(p, left, &tag, &hdr, &n) || tag != 0x30) return;
    p += hdr;
    left = n;
    while (left > 0 && tlv(p, left, &tag, &hdr, &n)) {
        if (visit(tag, p + hdr, n)) return;
        p += hdr + n;
        left -= hdr + n;
    }
}
constexpr uint8_t DNS_NAME = 0x82, IP_ADDRESS = 0x87;  // [2] dNSName, [7] iPAddress
}  // namespace

bool leaf_dns_name(const uint8_t* der, size_t len, char* out, size_t out_size) {
    bool ok = false;
    each_alt_name(der, len, [&](uint8_t tag, const uint8_t* name, size_t n) {
        // A wildcard names no host (fetching the parent domain could bring back another chain), so
        // the first exact name is taken.
        if (tag != DNS_NAME || n == 0 || name[0] == '*') return false;
        ok = n < out_size;
        for (size_t i = 0; i < n && ok; i++)
            ok = (name[i] < 0x80 && isalnum(name[i])) || name[i] == '.' || name[i] == '-' || name[i] == '_';
        if (!ok) return true;
        memcpy(out, name, n);
        out[n] = 0;
        return true;
    });
    return ok;
}

bool leaf_ipv4(const uint8_t* der, size_t len, char* out, size_t out_size) {
    bool ok = false;
    each_alt_name(der, len, [&](uint8_t tag, const uint8_t* name, size_t n) {
        in_addr address;
        char text[INET_ADDRSTRLEN] = {};
        if (tag == IP_ADDRESS && n == sizeof(address)) {
            memcpy(&address, name, n);
        } else if (tag == DNS_NAME && n < sizeof(text)) {
            memcpy(text, name, n);
            if (inet_pton(AF_INET, text, &address) != 1) return false;
        } else {
            return false;
        }
        ok = inet_ntop(AF_INET, &address, out, static_cast<socklen_t>(out_size)) != nullptr;
        return true;
    });
    return ok;
}

void** find_word(void* object, size_t size, const void* value) {
    uintptr_t words[SCAN_MAX / sizeof(uintptr_t)];
    size_t n = size < sizeof(words) ? size : sizeof(words);
    // The mapping may end before `size` bytes; a shorter read still covers the first members.
    while (n >= SCAN_MIN && !safe_read(object, words, n)) n /= 2;
    if (n < SCAN_MIN) return nullptr;
    for (size_t i = 0; i < n / sizeof(uintptr_t); i++)
        if (words[i] == reinterpret_cast<uintptr_t>(value)) return static_cast<void**>(object) + i;
    return nullptr;
}

void** find_certs_slot(void* session, const void* x509_method) {
    void** const method = find_word(session, SESSION_SCAN, x509_method);
    return method && method != session ? method - 1 : nullptr;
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
