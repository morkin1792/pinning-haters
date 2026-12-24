// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once
#include <stdio.h>
#include <stdlib.h>

#include <initializer_list>

#include "got/got_hook.h"
#include "log/log.h"
#include "tls/tls_hooks.h"

#ifdef EXPORTED  // built as a library, run.c calls it
#define main client_main
extern "C" int main(int, char**);
#endif

namespace ph::log {
void write(ipc::LogLevel, const char*, ...) {}
}  // namespace ph::log

#define CHECK(cond, ...)                                                     \
    do {                                                                     \
        if (!(cond)) {                                                       \
            fprintf(stderr, "FAIL %s:%d: %s: ", __FILE__, __LINE__, #cond); \
            fprintf(stderr, __VA_ARGS__);                                    \
            fputc('\n', stderr);                                             \
            exit(1);                                                         \
        }                                                                    \
    } while (0)

// The client: this program, or the library it was built as.
inline ph::got::Library client() {
    static const char here = 0;
    ph::got::Library self;
    CHECK(ph::got::library_of(&here, &self) || ph::got::find_library(nullptr, &self), "no client");
    return self;
}

// What the hook manager does for one row, on the client's own import slot. The slot is bound by now
// (-z now), as bionic binds every import.
inline void hook(const char* symbol, void* replacement, void** original) {
    const ph::got::Library self = client();
    void** slot = ph::got::find_slot(self, symbol);
    CHECK(slot && *slot, "%s is not imported", symbol);
    *original = *slot;
    CHECK(ph::got::hook_in(self, symbol, replacement) == *original, "%s", symbol);
}
