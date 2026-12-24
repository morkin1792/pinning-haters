// SPDX-License-Identifier: GPL-3.0-or-later
// The Go clients of fixture.go before and after tls/go_tls.cpp took over their library.
// Usage: go_tls LIBRARY
#include "../native_tls/check.h"

#include <dlfcn.h>
#include <string.h>

#include <string>

#include "tls/go_tls.h"
#include "tls/peer_chain.h"

static ph::tls::RealChain g_real;
static bool g_enabled = false;
namespace ph::tls {
const RealChain* interception_cas() { return g_enabled ? &g_real : nullptr; }
const RealChain* real_chain_for(const char* host, uint16_t port) {
    CHECK(g_enabled, "asked for a chain while off");
    return strcmp(host, "wanted.test") == 0 && port == 443 ? &g_real : nullptr;
}
}  // namespace ph::tls

int main(int argc, char** argv) {
    CHECK(argc == 2, "arguments");
    void* const handle = dlopen(argv[1], RTLD_NOW);
    CHECK(handle, "%s", dlerror());
    const auto call = [&](auto type, const char* name) {
        const auto f = reinterpret_cast<decltype(type)>(dlsym(handle, name));
        CHECK(f, "%s", name);
        return f;
    };
    const auto version = call(static_cast<char* (*)()>(nullptr), "go_version");
    const auto client = call(static_cast<char* (*)(int, int)>(nullptr), "go_client");
    const auto stress = call(static_cast<char* (*)(int, int)>(nullptr), "go_stress");
    const auto real = call(static_cast<void* (*)(int, int*)>(nullptr), "go_real");
    call(static_cast<void (*)()>(nullptr), "go_setup")();

    enum { NOT_INTERCEPTED = 6, OTHER_ROOTS, MODES, KINDS = 5 };
    const auto check = [&](bool swapped) {
        for (int mode = 0; mode < MODES; mode++) {
            for (int kind = 0; kind < KINDS; kind++) {
                const char* const why = client(mode, kind);
                const bool accepted = mode == NOT_INTERCEPTED || (swapped && mode != OTHER_ROOTS);
                CHECK(accepted == !why, "mode %d, kind %d, %s the swap: %s", mode, kind, swapped ? "after" : "before",
                      why ? why : "accepted");
            }
        }
    };
    check(false);

    ph::got::Library lib;
    CHECK(ph::got::find_library(ph::got::basename_of(argv[1]), &lib), "%s is not loaded", argv[1]);
    CHECK(ph::go_tls::install(lib) == ph::PatternResult::FAILED, "real_chain is off");
    check(false);

    int n;
    while (const void* der = real(static_cast<int>(g_real.ders.size()), &n))
        g_real.ders.emplace_back(static_cast<const char*>(der), static_cast<size_t>(n));
    CHECK(g_real.ders.size() == 2, "%zu", g_real.ders.size());
    g_enabled = true;
    CHECK(ph::go_tls::install(lib) == ph::PatternResult::APPLIED, "install");
    check(true);
    CHECK(ph::go_tls::install(lib) == ph::PatternResult::APPLIED, "a second pass");
    check(true);
    const char* const why = stress(16, 40);
    CHECK(!why, "in parallel: %s", why);
    printf("test_go_tls: %s\n", version());
    fflush(stdout);
    _exit(0);  // Go's threads are still there
}
