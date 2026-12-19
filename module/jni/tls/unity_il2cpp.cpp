// SPDX-License-Identifier: GPL-3.0-or-later
// pinning-haters — Zygisk-based TLS certificate pinning bypass for Android.
// Copyright (C) 2026 morkin1792 and contributors.
//
// This program is free software: you can redistribute it and/or modify it under the terms of the
// GNU General Public License as published by the Free Software Foundation, either version 3 of the
// License, or (at your option) any later version. This program is distributed WITHOUT ANY WARRANTY;
// see <https://www.gnu.org/licenses/> for details.
#include "unity_il2cpp.h"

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
};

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
    if (!handler) {
        PH_LOGI("[unity_il2cpp] no CertificateHandler class in %zu assemblies (UnityWebRequest stripped); nothing to do", count);
        return nullptr;
    }
    void* method = api.class_get_method_from_name(handler, "ValidateCertificateNative", 1);
    void** code = static_cast<void**>(method);
    if (!method || !*code) {
        PH_LOGW("[unity_il2cpp] CertificateHandler.ValidateCertificateNative not found or not compiled; nothing patched");
        return nullptr;
    }
    __atomic_store_n(code, reinterpret_cast<void*>(&accept_certificate), __ATOMIC_RELEASE);
    PH_LOGI("[unity_il2cpp] CertificateHandler.ValidateCertificateNative now accepts every certificate (%d ms after load)",
            waited_ms);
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
