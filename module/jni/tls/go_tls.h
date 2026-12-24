// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once

#include "../got/got_hook.h"
#include "../hooks/targets.h"

// real_chain for apps written in Go (gomobile and any other library with crypto/tls in it). Go brings its
// own TLS and its own certificate check, all of it private code called directly. Two kinds of calls
// still go through a pointer in RELRO, in every Go release since 1.18: the method that reads one received
// handshake message (interface tables), and the function that picks a TLS 1.2 key exchange (function
// values). Those pointers are swapped; their owners are found by name in the function table every Go
// program carries for its stack traces, so a stripped library is no obstacle.
//
// The idea: Go is handed the real server's certificates when it reads the certificate message, so
// its verification, the app's own roots and every pin callback judge the real chain and accept it. The
// proxy signs the handshake with its own key, though. So the proxy's certificate travels at the end of the
// same list, takes the first place for that one signature, and leaves the list when the server's
// last message arrives. What the app can read afterwards is the real chain again.
//
// Not reached: Go before 1.18 (another calling convention), and builds that rename or strip the function
// table on purpose (garble).
namespace ph::go_tls {

// ABSENT: no Go in this library, or Go without TLS. FAILED: Go with TLS that cannot be handled (real_chain
// is off, or a function is missing).
PatternResult install(const got::Library& lib);

}  // namespace ph::go_tls
