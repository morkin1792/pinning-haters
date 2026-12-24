// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once

#include "../got/got_hook.h"
#include "../hooks/targets.h"

// Rust libraries (rustls) that trust the public root list compiled into them: the webpki-roots and
// webpki-root-certs crates. Such a library never looks at Android's certificate store, so installing a
// CA on the phone changes nothing. Its verifier is Rust code with no name and no table to go through,
// but the list itself is data: a long array of pointers and lengths in RELRO, which the app copies
// when it sets up TLS. One entry per proxy CA is pointed at that CA instead, right after the library
// is loaded. The verifier then runs unchanged and finds the proxy's certificate issued by a root it
// knows, so host names, dates and signatures are still checked.
//
// The array is recognised by its shape, no string or symbol needed: at least MIN_RUN entries in a row
// whose pointers lead to DER of exactly the length given. A verifier the app wrote itself, or a root it
// reads from its own files, is tls/rust_verifier.h's: it shows them the real chain. The list still matters
// for a server whose real chain could not be fetched.
namespace ph::rust_roots {

// ABSENT: no such list. FAILED: there is one, but the proxy's CA is not known (real_chain is off).
PatternResult install(const got::Library& lib);

}  // namespace ph::rust_roots
