// SPDX-License-Identifier: GPL-3.0-or-later
// pinning-haters — Zygisk-based TLS certificate pinning bypass for Android.
// Copyright (C) 2026 morkin1792 and contributors.
//
// This program is free software: you can redistribute it and/or modify it under the terms of the
// GNU General Public License as published by the Free Software Foundation, either version 3 of the
// License, or (at your option) any later version. This program is distributed WITHOUT ANY WARRANTY;
// see <https://www.gnu.org/licenses/> for details.
#include "mono_btls.h"

#include <string.h>

#include <initializer_list>

#include "../log/log.h"

namespace ph::mono_btls {

namespace {

// mono/btls/btls-ssl-ctx.h
using VerifyFn = int (*)(void* instance, int preverify_ok, void* store_ctx);
using SetVerifyFn = void (*)(void* ctx, VerifyFn fn, int cert_required);
using DlsymFn = void* (*)(void* handle, const char* name);

DlsymFn g_dlsym = nullptr;
SetVerifyFn g_set_verify = nullptr;
VerifyFn g_verify = nullptr;

int verify(void* instance, int preverify_ok, void* store_ctx) {
    const int verdict = __atomic_load_n(&g_verify, __ATOMIC_ACQUIRE)(instance, preverify_ok, store_ctx);
    if (verdict != 1) PH_LOGD("[xamarin_mono] the app's callback rejected the chain; verdict overridden to ok");
    return 1;
}

// Every connection passes the same pointer: the managed side is one static method, and the runtime
// keeps one native entry per static method. A different one is passed on as it is, never mixed up.
void set_cert_verify_callback(void* ctx, VerifyFn fn, int cert_required) {
    VerifyFn known = nullptr;
    if (fn && (__atomic_compare_exchange_n(&g_verify, &known, fn, false, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE) || known == fn))
        fn = verify;
    else if (fn)
        PH_LOGW("[xamarin_mono] a second managed verify callback; left alone");
    __atomic_load_n(&g_set_verify, __ATOMIC_ACQUIRE)(ctx, fn, cert_required);
}

void* dlsym_hook(void* handle, const char* name) {
    const DlsymFn real = __atomic_load_n(&g_dlsym, __ATOMIC_ACQUIRE);
    // A tail call: for RTLD_DEFAULT and RTLD_NEXT the linker looks at who called.
    if (!name || strcmp(name, "mono_btls_ssl_ctx_set_cert_verify_callback") != 0) [[clang::musttail]] return real(handle, name);
    void* const found = real(handle, name);
    if (!found) return nullptr;
    __atomic_store_n(&g_set_verify, reinterpret_cast<SetVerifyFn>(found), __ATOMIC_RELEASE);
    return reinterpret_cast<void*>(&set_cert_verify_callback);
}

}  // namespace

PatternResult install(const got::Library&) {
    int hooked = 0;
    // The runtime itself, and the Android glue that answers for libraries the runtime could not open.
    for (const char* name : {"libmonosgen-2.0.so", "libmonodroid.so"}) {
        got::Library runtime;
        if (!got::find_library(name, &runtime)) continue;
        void** const slot = got::find_slot(runtime, "dlsym");
        if (!slot) continue;
        void* const current = __atomic_load_n(slot, __ATOMIC_ACQUIRE);
        if (current == reinterpret_cast<void*>(&dlsym_hook)) {
            hooked++;
            continue;
        }
        if (!current) continue;
        __atomic_store_n(&g_dlsym, reinterpret_cast<DlsymFn>(current), __ATOMIC_RELEASE);  // before the slot goes live
        if (got::hook_in(runtime, "dlsym", reinterpret_cast<void*>(&dlsym_hook))) hooked++;
    }
    return hooked ? PatternResult::APPLIED : PatternResult::FAILED;
}

}  // namespace ph::mono_btls
