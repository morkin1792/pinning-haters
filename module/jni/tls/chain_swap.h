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

#include <string>
#include <vector>

// real_chain for a statically linked BoringSSL (libflutter.so and friends). There is no exported
// function to call, so the pieces here work on BoringSSL's data layout instead: two structs that
// have kept their first fields since 2017, read through a call that fails rather than faults, and
// checked against the shape of real DER before anything is trusted. Nothing here hooks anything;
// tls/static_chain.cpp does the swap. Kept free of Android APIs so the host tests can run it.
namespace ph::chain_swap {

struct Bytes {
    const uint8_t* data;
    size_t len;
};

// DER checks, all of them for input that fills its length exactly. A name and a public key are the
// contents of the certificate's `subject` and `subjectPublicKeyInfo`, without the outer header.
bool is_name(const Bytes& der);
bool is_public_key(const Bytes& der);
// The two parts of a certificate; either output may be null. false: not one well-formed certificate.
bool subject_and_key(const Bytes& certificate, Bytes* subject, Bytes* key);

// Copies `len` bytes at `addr`, or returns false if any of them is unmapped.
bool safe_read(const void* addr, void* out, size_t len);

// The first dNSName of the certificate's subjectAltName, a leading "*." removed. An interception
// proxy mints its leaf for the host the app asked for, so this is that host. false: no usable name.
bool leaf_dns_name(const uint8_t* der, size_t len, char* out, size_t out_size);

// The first IPv4 address of the subjectAltName, as text, for a connection made to a bare address (no
// host name to ask for). Proxies write it as an iPAddress or as a dNSName (Burp). A certificate that
// lists several addresses names the first, not necessarily the one the app connected to; the servers
// behind one certificate are taken to present the same chain, as with names in leaf_dns_name.
bool leaf_ipv4(const uint8_t* der, size_t len, char* out, size_t out_size);

// Address of the first pointer-sized member of `object` that holds `value`, looking at up to `size`
// bytes (less when the memory ends earlier); nullptr when none does.
void** find_word(void* object, size_t size, const void* value);

// Address of SSL_SESSION::certs. The session keeps `certs` immediately before `x509_method`, and
// the method table's address is known (the caller located it), so the word before the one that
// holds that address is the slot. nullptr when the session does not carry the pointer.
void** find_certs_slot(void* session, const void* x509_method);

// The leaf's DER out of a STACK_OF(CRYPTO_BUFFER), every pointer read with safe_read and the result
// required to be one well-formed DER SEQUENCE. false means "not the layout we know": do nothing.
bool leaf_of(const void* stack, std::string* der);

// A STACK_OF(CRYPTO_BUFFER) laid out by hand over `ders` (leaf first), which must outlive it. The
// buffers carry a saturated reference count, which BoringSSL never increments or decrements, so
// the library can borrow and "release" them freely and nothing of ours is ever passed to its free.
void* make_buffer_stack(const std::vector<std::string>& ders);

}  // namespace ph::chain_swap
