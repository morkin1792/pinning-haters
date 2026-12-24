// SPDX-License-Identifier: GPL-3.0-or-later
// The Rust clients of src/lib.rs before and after tls/rust_verifier.cpp took over their library.
// Usage: rust_tls LIBRARY FOLDER
#include "../native_tls/check.h"

#include <dlfcn.h>
#include <string.h>

#include <fstream>
#include <iterator>
#include <string>

#include "tls/peer_chain.h"
#include "tls/rust_verifier.h"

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
    CHECK(argc == 3, "arguments");
    void* const handle = dlopen(argv[1], RTLD_NOW);
    CHECK(handle, "%s", dlerror());
    const auto call = [&](auto type, const char* name) {
        const auto f = reinterpret_cast<decltype(type)>(dlsym(handle, name));
        CHECK(f, "%s", name);
        return f;
    };
    call(static_cast<void (*)(const char*)>(nullptr), "rust_setup")(argv[2]);
    const auto client = call(static_cast<const char* (*)(int, int, bool, int)>(nullptr), "rust_client");
    const auto stress = call(static_cast<const char* (*)(int, int)>(nullptr), "rust_stress");

    enum { RELEASES = 4, OTHER_ROOTS = 4, KINDS, REAL_SERVER = 0, SERVERS = 5 };
    const auto check = [&](bool swapped) {
        for (int i = 0; i < RELEASES * KINDS * 2 * SERVERS; i++) {
            const int release = i % RELEASES, kind = i / RELEASES % KINDS, server = i / RELEASES / KINDS % SERVERS;
            const bool tls13 = i / RELEASES / KINDS / SERVERS;
            const char* const why = client(release, kind, tls13, server);
            const bool accepted = kind != OTHER_ROOTS && (server == REAL_SERVER || swapped);
            CHECK(accepted == !why, "rustls 0.%d, kind %d, TLS 1.%d, server %d, %s the swap: %s", 20 + release, kind,
                  tls13 ? 3 : 2, server, swapped ? "after" : "before", why ? why : "accepted");
        }
    };
    check(false);

    ph::got::Library lib;
    CHECK(ph::got::find_library(ph::got::basename_of(argv[1]), &lib), "%s is not loaded", argv[1]);
    CHECK(ph::rust_verifier::install(lib) == ph::PatternResult::FAILED, "real_chain is off");
    check(false);

    for (const char* name : {"real.der", "real_ca.der"}) {
        std::ifstream f(std::string(argv[2]) + "/" + name, std::ios::binary);
        g_real.ders.emplace_back(std::istreambuf_iterator<char>(f), std::istreambuf_iterator<char>());
        CHECK(!g_real.ders.back().empty(), "%s", name);
    }
    g_enabled = true;
    CHECK(ph::rust_verifier::install(lib) == ph::PatternResult::APPLIED, "install");
    check(true);
    CHECK(ph::rust_verifier::install(lib) == ph::PatternResult::APPLIED, "a second pass");
    check(true);
    const char* const why = stress(16, 200);
    CHECK(!why, "in parallel: %s", why);
    printf("test_rust_tls: %s, %zu verifiers\n", ph::got::basename_of(argv[1]), ph::rust_verifier::locate(lib).size());
}
