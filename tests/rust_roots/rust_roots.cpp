// SPDX-License-Identifier: GPL-3.0-or-later
// The three Rust clients of src/lib.rs before and after the swap of tls/rust_roots.cpp.
// Usage: rust_roots PORT LIBRARY accepted|refused [CA.pem...]; without a CA the swap has to say so.
#include "../native_tls/check.h"

#include <dlfcn.h>
#include <string.h>

#include <openssl/pem.h>
#include <openssl/x509.h>

#include <string>

#include "tls/peer_chain.h"
#include "tls/rust_roots.h"

static ph::tls::RealChain* g_cas;  // static: the library ends up pointing into it
namespace ph::tls {
const RealChain* interception_cas() { return g_cas; }
}  // namespace ph::tls

int main(int argc, char** argv) {
    CHECK(argc >= 4, "arguments");
    const std::string address = std::string("127.0.0.1:") + argv[1];
    void* const handle = dlopen(argv[2], RTLD_NOW);
    CHECK(handle, "%s", dlerror());
    const auto client = reinterpret_cast<const char* (*)(int, const char*, const char*, const char*)>(dlsym(handle, "rust_client"));
    CHECK(client, "rust_client");
    const auto check = [&](bool accepted, const char* when) {
        for (int form = 0; form < 3; form++) {
            const char* why = client(form, address.c_str(), "wanted.test", "");
            CHECK(accepted ? !why : why && strstr(why, "UnknownIssuer"), "form %d, %s: %s", form, when, why ? why : "accepted");
        }
    };
    check(false, "before the swap");

    for (int i = 4; i < argc; i++) {
        if (!g_cas) g_cas = new ph::tls::RealChain;
        FILE* f = fopen(argv[i], "r");
        CHECK(f, "%s", argv[i]);
        X509* x = PEM_read_X509(f, nullptr, nullptr, nullptr);
        fclose(f);
        CHECK(x, "%s", argv[i]);
        unsigned char* der = nullptr;
        const int n = i2d_X509(x, &der);
        g_cas->ders.emplace_back(reinterpret_cast<char*>(der), static_cast<size_t>(n));
        OPENSSL_free(der);
        X509_free(x);
    }
    ph::got::Library lib;
    CHECK(ph::got::find_library(ph::got::basename_of(argv[2]), &lib), "%s is not loaded", argv[2]);
    const auto expected = g_cas ? ph::PatternResult::APPLIED : ph::PatternResult::FAILED;
    CHECK(ph::rust_roots::install(lib) == expected, "install");
    CHECK(ph::rust_roots::install(lib) == expected, "a second pass");
    check(strcmp(argv[3], "accepted") == 0, "after the swap");
    printf("test_rust_roots: %d CA(s), %s\n", argc - 4, argv[3]);
}
