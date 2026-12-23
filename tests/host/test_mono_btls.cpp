// SPDX-License-Identifier: GPL-3.0-or-later
// Host-side test for tls/mono_btls.cpp: a stand-in runtime resolves a stand-in TLS library's
// functions by name, before and after the hook. argv[1] is the directory with both.
#include <dlfcn.h>
#include <stdio.h>
#include <stdlib.h>

#include <string>

#include "log/log.h"
#include "tls/mono_btls.h"

using namespace ph;

namespace ph::log {
void write(ipc::LogLevel, const char*, ...) {}
void coverage(SurfaceId, const char*, ...) {}
}  // namespace ph::log

#define CHECK(cond)                                                          \
    do {                                                                     \
        if (!(cond)) {                                                       \
            fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond); \
            exit(1);                                                         \
        }                                                                    \
    } while (0)

using VerifyFn = int (*)(void*, int, void*);
struct Ctx {
    void* instance;
    VerifyFn verify;
};

static int asked = 0;
static void* asked_for = nullptr;
static int rejects(void* instance, int, void*) {
    asked++;
    asked_for = instance;
    return 0;
}
static int other(void*, int, void*) { return 0; }

int main(int, char** argv) {
    const std::string dir = argv[1];
    void* const runtime = dlopen((dir + "/libmonosgen-2.0.so").c_str(), RTLD_NOW);
    CHECK(runtime);
    const auto symbol = reinterpret_cast<void* (*)(void*, const char*)>(dlsym(runtime, "runtime_symbol"));
    void* const tls = dlopen((dir + "/libmono-btls-shared.so").c_str(), RTLD_NOW);
    CHECK(symbol && tls);

    const auto connect = [&](void* instance, VerifyFn fn) {
        Ctx c{};
        reinterpret_cast<void (*)(void*, void*)>(symbol(tls, "mono_btls_ssl_ctx_initialize"))(&c, instance);
        reinterpret_cast<void (*)(void*, VerifyFn, int)>(symbol(tls, "mono_btls_ssl_ctx_set_cert_verify_callback"))(&c, fn, 0);
        return reinterpret_cast<int (*)(void*)>(symbol(tls, "mono_btls_ssl_connect"))(&c);
    };
    int a, b;
    CHECK(connect(&a, rejects) == 0 && asked == 1);

    got::Library lib;
    CHECK(got::find_library("libmono-btls-shared.so", &lib));
    CHECK(mono_btls::install(lib) == PatternResult::APPLIED);
    CHECK(mono_btls::install(lib) == PatternResult::APPLIED);  // a re-scan does not stack
    // The app's callback still runs, for the right connection; its answer no longer counts.
    CHECK(connect(&a, rejects) == 1 && asked == 2 && asked_for == &a);
    CHECK(connect(&b, rejects) == 1 && asked == 3 && asked_for == &b);
    CHECK(connect(&a, nullptr) == 0);
    CHECK(connect(&a, other) == 0);  // a second callback is never answered by the first one
    CHECK(symbol(tls, "mono_btls_ssl_connect") == dlsym(tls, "mono_btls_ssl_connect"));
    CHECK(!symbol(tls, "no_such_function"));
    CHECK(symbol(RTLD_DEFAULT, "malloc"));
    printf("test_mono_btls: ok\n");
}
