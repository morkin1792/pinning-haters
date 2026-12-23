// SPDX-License-Identifier: GPL-3.0-or-later
// pinning-haters — Zygisk-based TLS certificate pinning bypass for Android.
// Copyright (C) 2026 morkin1792 and contributors.
//
// This program is free software: you can redistribute it and/or modify it under the terms of the
// GNU General Public License as published by the Free Software Foundation, either version 3 of the
// License, or (at your option) any later version. This program is distributed WITHOUT ANY WARRANTY;
// see <https://www.gnu.org/licenses/> for details.
#include "unity_il2cpp.h"

#include <elf.h>
#include <link.h>
#include <pthread.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

#include "../log/log.h"

namespace ph::unity_il2cpp {

namespace {

struct Api : Reflection {
    void* (*get_corlib)();
    void* (*class_from_name)(const void* image, const char* ns, const char* name);
    void* (*class_get_method_from_name)(void* klass, const char* name, int argc);
    const void* install_unitytls_interface;
};

// ---- .NET's own TLS (HttpClient, HttpWebRequest, SslStream) ------------------------------------
//
// In a Unity game Mono's class library does TLS through UnityTLS, reached through a table of
// function pointers that libunity hands to the runtime (Mono.Unity.UnityTls.GetUnityTlsInterface,
// copied into managed delegates on first use). Every .NET connection registers one managed verify
// callback per connection through the table's unitytls_tlsctx_set_x509verify_callback, and that
// callback is where the system trust check, ServicePointManager's callback and
// HttpClientHandler.ServerCertificateCustomValidationCallback all run. Swapping that one entry for
// a wrapper that registers a callback answering "success" turns all of them off at once.
//
// The table's address: libunity hands it to the runtime with il2cpp_unity_install_unitytls_interface,
// which stores it in a static (`adrp xN, page; str x0, [xN, #off]; ret`, behind a `b` thunk in the
// export table). The getter icall is linked directly in current builds, so il2cpp_resolve_icall does
// not know it; the store is decoded instead (interface_static below).
//
// The table layout is Mono's unitytls_interface_struct (mcs/class/System/Mono.UnityTls/UnityTls.cs):
// a u64 and a two-u32 protocol range, then function pointers; set_x509verify_callback is the 22nd.
constexpr size_t kTableHeader = 16;
constexpr size_t kSetVerifySlot = 21;

using VerifyCallback = uint32_t (*)(void* user_data, void* chain, void* error_state);
using SetVerify = void (*)(void* ctx, VerifyCallback cb, void* user_data, void* error_state);
SetVerify g_set_verify = nullptr;

uint32_t verify_success(void*, void*, void*) { return 0; }  // UNITYTLS_X509VERIFY_SUCCESS

void set_verify_hook(void* ctx, VerifyCallback, void* user_data, void* error_state) {
    g_set_verify(ctx, &verify_success, user_data, error_state);
}

}  // namespace

void* interface_static(const void* install) {
    if (!install) return nullptr;
    constexpr uint32_t kBtiC = 0xd503245f;  // builds with branch protection start both functions with it
    auto* code = static_cast<const uint32_t*>(install);
    if (code[0] == kBtiC) code++;
    if ((code[0] & 0xfc000000u) == 0x14000000u) {  // B: the export is a thunk
        int64_t imm = code[0] & 0x03ffffffu;
        if (imm & 0x02000000) imm -= 0x04000000;
        code = reinterpret_cast<const uint32_t*>(reinterpret_cast<uintptr_t>(code) + imm * 4);
        if (code[0] == kBtiC) code++;
    }
    const uint32_t adrp = code[0], str = code[1], ret = code[2];
    if ((adrp & 0x9f000000u) != 0x90000000u || (str & 0xffc0001fu) != 0xf9000000u || ret != 0xd65f03c0u ||
        ((str >> 5) & 31) != (adrp & 31))
        return nullptr;
    int64_t page = static_cast<int64_t>(((adrp >> 5) & 0x7ffff) << 2 | ((adrp >> 29) & 3)) << 12;
    if (page & (int64_t{1} << 32)) page -= int64_t{1} << 33;
    const uintptr_t base = (reinterpret_cast<uintptr_t>(code) & ~uintptr_t{0xfff}) + page;
    return reinterpret_cast<void*>(base + ((str >> 10) & 0xfff) * 8);
}

namespace {

bool inside(const got::Library& lib, const void* addr, bool executable) {
    const auto a = reinterpret_cast<uintptr_t>(addr);
    for (uint16_t i = 0; i < lib.phnum; i++) {
        const ElfW(Phdr)& p = lib.phdr[i];
        if (p.p_type != PT_LOAD || (executable && !(p.p_flags & PF_X))) continue;
        const uintptr_t start = lib.bias + p.p_vaddr;
        if (a >= start && a < start + p.p_memsz) return true;
    }
    return false;
}

// Swaps the entry in one table. True when the table is ours afterwards.
bool patch_table(const got::Library& unity, void* table) {
    static pthread_mutex_t lock = PTHREAD_MUTEX_INITIALIZER;  // the start-up thread and connect_hook
    auto** slots = reinterpret_cast<void**>(static_cast<char*>(table) + kTableHeader);
    void** const slot = &slots[kSetVerifySlot];
    void* const ours = reinterpret_cast<void*>(&set_verify_hook);
    pthread_mutex_lock(&lock);
    void* const current = __atomic_load_n(slot, __ATOMIC_ACQUIRE);
    bool done = current == ours;
    // Every entry up to ours must be code in libunity; anything else means another layout.
    bool known = !done;
    for (size_t i = 0; known && i <= kSetVerifySlot; i++) known = inside(unity, slots[i], true);
    if (known && g_set_verify && g_set_verify != reinterpret_cast<SetVerify>(current)) {
        PH_LOGW("[unity_il2cpp] two UnityTls tables register the verify callback through different functions; one left alone");
        known = false;
    }
    if (known) {
        // The original is recorded before the swap, so the wrapper never runs without it.
        g_set_verify = reinterpret_cast<SetVerify>(current);
        if (inside(unity, slot, false)) {
            done = got::hook_slot(unity, slot, ours) != nullptr;
        } else {  // heap memory: already writable
            __atomic_store_n(slot, ours, __ATOMIC_SEQ_CST);
            done = true;
        }
    }
    pthread_mutex_unlock(&lock);
    return done;
}

void patch_dotnet_tls(const Api& api) {
    got::Library unity{};
    if (!got::find_library("libunity.so", &unity)) return;
    void** stored = static_cast<void**>(interface_static(api.install_unitytls_interface));
    if (!stored) {
        PH_LOGW("[unity_il2cpp] il2cpp_unity_install_unitytls_interface has an unknown shape; .NET TLS not patched");
        return;
    }
    void* table = nullptr;
    for (int waited = 0; !(table = __atomic_load_n(stored, __ATOMIC_ACQUIRE)) && waited < 10000; waited += 20)
        usleep(20 * 1000);
    if (!table)
        PH_LOGW("[unity_il2cpp] libunity never installed its UnityTls interface; .NET TLS not patched");
    else if (!patch_table(unity, table))
        PH_LOGW("[unity_il2cpp] UnityTls interface: unknown layout, .NET TLS not patched");
    else
        PH_LOGI("[unity_il2cpp] .NET TLS (HttpClient, HttpWebRequest, SslStream) now accepts every certificate");
}

}  // namespace

// ---- Unity's own HTTP client (UnityWebRequest) ---------------------------------------------------
//
// UnityWebRequest is a libcurl inside libunity, and that curl registers its verify callback through
// the same kind of table, slot included. Its table is a second copy: libunity builds one for its own
// use and one for the C# runtime, each in a static of its own, the first time somebody asks. Nothing
// exported points at curl's copy, so it is searched by its header (a u64 that is 1, then the oldest
// and newest protocol) followed by libunity code pointers. Only zero-initialized data is searched:
// that is where both copies are, and C++ vtables, the other long runs of code pointers, are not there.
int patch_unity_tables(const got::Library& unity) {
    struct Header {
        uint64_t invalid_handle;
        uint32_t min_protocol, max_protocol;
    };
    static_assert(sizeof(Header) == kTableHeader);
    constexpr uint32_t kMaxProtocol = 15;  // 2 is TLS 1.2, 3 is TLS 1.3
    constexpr size_t kTableBytes = kTableHeader + (kSetVerifySlot + 1) * sizeof(void*);
    int tables = 0;
    for (uint16_t i = 0; i < unity.phnum; i++) {
        const ElfW(Phdr)& p = unity.phdr[i];
        if (p.p_type != PT_LOAD || !(p.p_flags & PF_W)) continue;
        const uintptr_t end = unity.bias + p.p_vaddr + p.p_memsz;
        for (uintptr_t a = (unity.bias + p.p_vaddr + p.p_filesz + 7) & ~uintptr_t{7}; a + kTableBytes <= end; a += 8) {
            const auto* h = reinterpret_cast<const Header*>(a);
            if (h->invalid_handle != 1 || !h->min_protocol || h->min_protocol > h->max_protocol ||
                h->max_protocol > kMaxProtocol)
                continue;
            if (patch_table(unity, reinterpret_cast<void*>(a))) tables++;
        }
    }
    return tables;
}

void* orig_connect = nullptr;

// curl's table exists from its first use on, which no exported function announces; its first
// connection comes after that and before the handshake.
int connect_hook(int fd, const sockaddr* address, socklen_t length) {
    static int known = 0, searches = 0;
    // Until both copies are ours: a connection of the engine itself can come before curl's first.
    // The search reads about a megabyte, nothing next to a connection.
    if (__atomic_load_n(&known, __ATOMIC_RELAXED) < 2) {
        got::Library unity{};
        const int now = got::find_library("libunity.so", &unity) ? patch_unity_tables(unity) : 0;
        if (__atomic_exchange_n(&known, now, __ATOMIC_RELAXED) < now)
            PH_LOGI("[unity_il2cpp] UnityTls tables accepting every certificate: %d (UnityWebRequest, .NET)", now);
        // Not on the first connections: the engine's own can come before curl builds its table.
        if (now < 2 && __atomic_add_fetch(&searches, 1, __ATOMIC_RELAXED) == 5)
            PH_LOGW("[unity_il2cpp] only %d of 2 UnityTls tables found; if UnityWebRequest refuses the proxy, set trust_proxy_ca for this app", now);
    }
    return reinterpret_cast<decltype(&connect_hook)>(orig_connect)(fd, address, length);
}

namespace {

// ---- TLS written in C# --------------------------------------------------------------------------
//
// NotifyServerCertificate is only ever called through the TlsAuthentication interface, so through the
// implementing class's vtable. The runtime fills that vtable when the class is first used, copying
// the code pointers of its MethodInfos: swapping those before the game's code runs is enough, and
// the wrapper receives the MethodInfo it stands for. The original runs from a copy of the MethodInfo
// taken before the swap, through il2cpp_runtime_invoke, which catches the C# exception.
constexpr size_t kMethodInfoWords = 11;  // sizeof(MethodInfo) in current runtimes; older ones are smaller
constexpr int kMaxVerdicts = 32;

struct Verdict {
    const void* method;
    void* original[kMethodInfoWords];
};
Verdict g_verdicts[kMaxVerdicts];
int g_verdict_count = 0;
decltype(Reflection::runtime_invoke) g_runtime_invoke = nullptr;

void notify_server_certificate(void* self, void* certificate, const void* method) {
    const int count = __atomic_load_n(&g_verdict_count, __ATOMIC_ACQUIRE);
    for (int i = 0; i < count; i++) {
        if (g_verdicts[i].method != method) continue;
        void* params[] = {certificate};
        void* thrown = nullptr;
        g_runtime_invoke(g_verdicts[i].original, self, params, &thrown);
        if (thrown) PH_LOGI("[unity_il2cpp] a TLS client written in C# refused the certificate; overridden");
        return;
    }
}

// Declared by the class itself or by a class it extends.
bool implements_tls_authentication(const Reflection& api, void* klass) {
    for (; klass; klass = api.class_get_parent(klass)) {
        void* iter = nullptr;
        while (void* iface = api.class_get_interfaces(klass, &iter))
            if (strcmp(api.class_get_name(iface), "TlsAuthentication") == 0) return true;
    }
    return false;
}

// "NotifyServerCertificate", or "<interface>.NotifyServerCertificate" for an explicit implementation.
bool is_verdict(const char* name) {
    const char* dot = strrchr(name, '.');
    return strcmp(dot ? dot + 1 : name, "NotifyServerCertificate") == 0;
}

template <typename F>
void each_class(const Reflection& api, F&& visit) {
    size_t assemblies = 0;
    void** list = api.domain_get_assemblies(nullptr, &assemblies);
    for (size_t a = 0; a < assemblies; a++) {
        const void* image = api.assembly_get_image(list[a]);
        const size_t classes = api.image_get_class_count(image);
        for (size_t i = 0; i < classes; i++)
            if (void* klass = api.image_get_class(image, i)) visit(klass);
    }
}

}  // namespace

int patch_csharp_tls(const Reflection& api) {
    // Names first: most games have no such library, and names cost far less than interface lists.
    size_t classes = 0;
    void* found = nullptr;
    each_class(api, [&](void* klass) {
        classes++;
        if (!found && strcmp(api.class_get_name(klass), "TlsAuthentication") == 0) found = klass;
    });
    if (!found) {
        PH_LOGI("[unity_il2cpp] no TLS written in C# among %zu classes", classes);
        return 0;
    }
    g_runtime_invoke = api.runtime_invoke;
    int patched = 0;
    each_class(api, [&](void* klass) {
        if (!implements_tls_authentication(api, klass)) return;
        void* iter = nullptr;
        while (void* method = api.class_get_methods(klass, &iter)) {
            void** info = static_cast<void**>(method);
            // An abstract method has no code; the class that overrides it is visited too.
            if (!info[0] || api.method_get_param_count(method) != 1 || !is_verdict(api.method_get_name(method))) continue;
            if (g_verdict_count == kMaxVerdicts) {
                PH_LOGW("[unity_il2cpp] more than %d C# TLS verdicts; %s left alone", kMaxVerdicts, api.class_get_name(klass));
                return;
            }
            Verdict& v = g_verdicts[g_verdict_count];
            v.method = method;
            memcpy(v.original, info, sizeof(v.original));
            __atomic_store_n(&g_verdict_count, g_verdict_count + 1, __ATOMIC_RELEASE);
            void* const code = info[0];
            void* const wrapper = reinterpret_cast<void*>(&notify_server_certificate);
            // In newer runtimes the second word is virtualMethodPointer, the one vtables copy; for a
            // class it equals the first. In older ones it is the invoker and stays.
            if (info[1] == code) __atomic_store_n(&info[1], wrapper, __ATOMIC_RELEASE);
            __atomic_store_n(&info[0], wrapper, __ATOMIC_RELEASE);
            patched++;
            if (api.class_is_inited && api.class_is_inited(klass))
                PH_LOGW("[unity_il2cpp] %s was in use before the patch; its certificate check may still run", api.class_get_name(klass));
        }
    });
    PH_LOGI("[unity_il2cpp] TLS written in C#: %d certificate check%s overridden (%zu classes searched)", patched,
            patched == 1 ? "" : "s", classes);
    return patched;
}

namespace {

// The handler's verdict, for every CertificateHandler: (this, certificateData, method) -> bool.
bool accept_certificate(void*, void*, const void*) { return true; }

void* patch_when_ready(void* arg) {
    const Api api = *static_cast<Api*>(arg);
    delete static_cast<Api*>(arg);
    // il2cpp_get_corlib reads a static that il2cpp_init fills; until then nothing else may be called.
    int waited_ms = 0;
    while (!api.get_corlib() && waited_ms < 60000) {
        usleep(20 * 1000);
        waited_ms += 20;
    }
    if (!api.get_corlib()) {
        PH_LOGW("[unity_il2cpp] the IL2CPP runtime did not start within 60 s; nothing patched");
        return nullptr;
    }
    // Only metadata lookups from here: they take the runtime's own locks and allocate with malloc,
    // never through the GC, so this thread needs no attaching (il2cpp_thread_attach would make it
    // visible to the runtime). il2cpp_domain_get is avoided for the same reason: it allocates the
    // domain through the GC when called before the runtime creates it, which aborts on this thread.
    // The assembly list ignores its domain argument.
    size_t count = 0;
    void** assemblies = api.domain_get_assemblies(nullptr, &count);
    void* handler = nullptr;
    for (size_t i = 0; i < count && !handler; i++)
        handler = api.class_from_name(api.assembly_get_image(assemblies[i]), "UnityEngine.Networking", "CertificateHandler");
    void* method = handler ? api.class_get_method_from_name(handler, "ValidateCertificateNative", 1) : nullptr;
    void** code = static_cast<void**>(method);
    if (!handler)
        PH_LOGI("[unity_il2cpp] no CertificateHandler class in %zu assemblies (UnityWebRequest stripped)", count);
    else if (!method || !*code)
        PH_LOGW("[unity_il2cpp] CertificateHandler.ValidateCertificateNative not found or not compiled; not patched");
    else {
        __atomic_store_n(code, reinterpret_cast<void*>(&accept_certificate), __ATOMIC_RELEASE);
        PH_LOGI("[unity_il2cpp] CertificateHandler.ValidateCertificateNative now accepts every certificate (%d ms after load)",
                waited_ms);
    }
    // Before the .NET part, which may wait for libunity: this one must win against the game's own code.
    if (api.image_get_class_count && api.image_get_class && api.class_get_name && api.class_get_parent &&
        api.class_get_interfaces && api.class_get_methods && api.method_get_name && api.method_get_param_count &&
        api.runtime_invoke) {
        timespec from{}, to{};
        clock_gettime(CLOCK_MONOTONIC, &from);
        patch_csharp_tls(api);
        clock_gettime(CLOCK_MONOTONIC, &to);
        PH_LOGD("[unity_il2cpp] class search took %ld ms",
                static_cast<long>((to.tv_sec - from.tv_sec) * 1000 + (to.tv_nsec - from.tv_nsec) / 1000000));
    } else {
        PH_LOGW("[unity_il2cpp] the runtime does not export its reflection API; TLS written in C# not patched");
    }
    patch_dotnet_tls(api);
    return nullptr;
}

}  // namespace

PatternResult install(const got::Library& lib) {
#define EXPORT(field, name) api->field = reinterpret_cast<decltype(api->field)>(got::find_export(lib, name))
    auto* api = new Api{};
    EXPORT(get_corlib, "il2cpp_get_corlib");
    EXPORT(domain_get_assemblies, "il2cpp_domain_get_assemblies");
    EXPORT(assembly_get_image, "il2cpp_assembly_get_image");
    EXPORT(class_from_name, "il2cpp_class_from_name");
    EXPORT(class_get_method_from_name, "il2cpp_class_get_method_from_name");
    EXPORT(image_get_class_count, "il2cpp_image_get_class_count");
    EXPORT(image_get_class, "il2cpp_image_get_class");
    EXPORT(class_get_name, "il2cpp_class_get_name");
    EXPORT(class_get_parent, "il2cpp_class_get_parent");
    EXPORT(class_get_interfaces, "il2cpp_class_get_interfaces");
    EXPORT(class_get_methods, "il2cpp_class_get_methods");
    EXPORT(method_get_name, "il2cpp_method_get_name");
    EXPORT(method_get_param_count, "il2cpp_method_get_param_count");
    EXPORT(runtime_invoke, "il2cpp_runtime_invoke");
    EXPORT(class_is_inited, "il2cpp_class_is_inited");
    api->install_unitytls_interface = reinterpret_cast<const void*>(got::find_export(lib, "il2cpp_unity_install_unitytls_interface"));
#undef EXPORT
    if (!api->get_corlib || !api->domain_get_assemblies || !api->assembly_get_image || !api->class_from_name ||
        !api->class_get_method_from_name) {
        delete api;
        return PatternResult::FAILED;
    }
    // The runtime starts after the library loads; a short-lived thread waits for it, patches, exits.
    pthread_t t;
    pthread_attr_t attr;
    pthread_attr_init(&attr);
    pthread_attr_setdetachstate(&attr, PTHREAD_CREATE_DETACHED);
    const bool started = pthread_create(&t, &attr, patch_when_ready, api) == 0;
    pthread_attr_destroy(&attr);
    if (!started) {
        delete api;
        return PatternResult::FAILED;
    }
    return PatternResult::APPLIED;
}

}  // namespace ph::unity_il2cpp
