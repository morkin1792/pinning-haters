// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once
#include <stdio.h>
#include <stdlib.h>

#include <initializer_list>

#include "got/got_hook.h"
#include "log/log.h"
#include "tls/tls_hooks.h"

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

// What the hook manager does for one row, on this program's own import slot. The slot is bound by now
// (-z now), as bionic binds every import.
inline void hook(const char* symbol, void* replacement, void** original) {
    ph::got::Library self;
    CHECK(ph::got::find_library(nullptr, &self), "no main program");
    void** slot = ph::got::find_slot(self, symbol);
    CHECK(slot && *slot, "%s is not imported", symbol);
    *original = *slot;
    CHECK(ph::got::hook_in(self, symbol, replacement) == *original, "%s", symbol);
}
