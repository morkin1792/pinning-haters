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
#include <unistd.h>

#include "../log/log.h"

namespace ph::unity_il2cpp {

namespace {

struct Api {
    void* (*get_corlib)();
    void** (*domain_get_assemblies)(const void* domain, size_t* size);
    void* (*assembly_get_image)(const void* assembly);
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
    auto* code = static_cast<const uint32_t*>(install);
    if ((code[0] & 0xfc000000u) == 0x14000000u) {  // B: the export is a thunk
        int64_t imm = code[0] & 0x03ffffffu;
        if (imm & 0x02000000) imm -= 0x04000000;
        code = reinterpret_cast<const uint32_t*>(reinterpret_cast<uintptr_t>(code) + imm * 4);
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
    if (!table) {
        PH_LOGW("[unity_il2cpp] libunity never installed its UnityTls interface; .NET TLS not patched");
        return;
    }
    auto** slots = reinterpret_cast<void**>(static_cast<char*>(table) + kTableHeader);
    // Every entry up to ours must be code in libunity; anything else means another layout.
    for (size_t i = 0; i <= kSetVerifySlot; i++)
        if (!inside(unity, slots[i], true)) {
            PH_LOGW("[unity_il2cpp] UnityTls interface entry %zu is not libunity code: unknown layout, .NET TLS not patched", i);
            return;
        }
    void** slot = &slots[kSetVerifySlot];
    if (inside(unity, slot, false)) {
        g_set_verify = reinterpret_cast<SetVerify>(*slot);
        if (!got::hook_slot(unity, slot, reinterpret_cast<void*>(&set_verify_hook))) return;
    } else {
        // Heap memory: already writable. The original is recorded before the swap, so the wrapper
        // never runs without it.
        g_set_verify = reinterpret_cast<SetVerify>(*slot);
        __atomic_store_n(slot, reinterpret_cast<void*>(&set_verify_hook), __ATOMIC_SEQ_CST);
    }
    PH_LOGI("[unity_il2cpp] .NET TLS (HttpClient, HttpWebRequest, SslStream) now accepts every certificate");
}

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
