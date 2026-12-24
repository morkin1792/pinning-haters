// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once

#include <vector>

#include "../got/got_hook.h"
#include "../hooks/targets.h"

// real_chain for Rust libraries that use rustls. Whatever decides about the server's certificate there
// (rustls' own check, one that asks Android, or a pin the app wrote) is an object behind the trait
// ServerCertVerifier, and rustls calls it through the trait's table of functions, which is RELRO data. The
// table has no name, but its shape is known, and so are the arguments of its functions. Both the shape
// and every single call are checked, so a wrong guess about a table costs a few instructions and changes
// nothing.
//
// The verifier is handed the real server's certificates in place of the proxy's and runs unchanged. The
// signature of the handshake, which the proxy made with its own key, is then checked against the
// proxy's certificate as before. The connection's own list of certificates gets the real ones too, because
// some apps pin what `peer_certificates()` returns afterwards; its length stays the proxy's.
//
// Covers rustls 0.20 to 0.23. tls/rust_roots.h stays as the second way in for a host whose real chain is
// not available.
namespace ph::rust_verifier {

// The three slots of one table that matter: the server's certificate, and the signature in TLS 1.2 and 1.3.
struct Table {
    void** certificate;
    void** signature[2];
};
std::vector<Table> locate(const got::Library& lib);

// ABSENT: no such table. FAILED: there is one, but the real chain is not available (real_chain is off).
PatternResult install(const got::Library& lib);

}  // namespace ph::rust_verifier
