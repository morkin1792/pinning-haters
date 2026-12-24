// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once

#include <stddef.h>
#include <stdint.h>

#include "../got/got_hook.h"
#include "../hooks/targets.h"

// mbedTLS linked into an app's own library with hidden symbols: no import slot to change and no export to
// call. The one thing it leaves in a data page is `mbedtls_pk_info_t`, a RELRO table of functions per kind of
// public key. One member allocates the key object, and mbedTLS calls it while it parses a certificate, which
// for the server's certificate is right before the check. The connection is then in a register or a little
// further up the stack. It is recognised by its first members and gets a verify callback that finds no
// problem, the same the rows for a shared mbedTLS install.
//
// Covers 2.7 to 3.6. In 4.x the tables have no such member.
namespace ph::mbedtls_static {

// The slots that allocate a key, one per table; how many were found, at most `max`.
size_t locate(const got::Library& lib, void*** out, size_t max);

// Members of a connection that is waiting for the server's certificate, and of its configuration. Null when
// `candidate` is something else. A connection has a verify callback of its own since 2.28 (`connection`);
// before that, and in TLS 1.3 up to 3.6.0, only the configuration's counts (`config`).
struct VerifySlots {
    void** connection;
    void** config;
};
VerifySlots verify_slots(uintptr_t candidate);

PatternResult install(const got::Library& lib);

}  // namespace ph::mbedtls_static
