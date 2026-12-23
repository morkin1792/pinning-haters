// SPDX-License-Identifier: GPL-3.0-or-later
// pinning-haters — Zygisk-based TLS certificate pinning bypass for Android.
// Copyright (C) 2026 morkin1792 and contributors.
//
// This program is free software: you can redistribute it and/or modify it under the terms of the
// GNU General Public License as published by the Free Software Foundation, either version 3 of the
// License, or (at your option) any later version. This program is distributed WITHOUT ANY WARRANTY;
// see <https://www.gnu.org/licenses/> for details.
#pragma once

#include <stddef.h>
#include <stdint.h>
#include <sys/socket.h>

#include "../got/got_hook.h"
#include "../hooks/targets.h"

// Unity games: C# pinning written as a CertificateHandler subclass (IL2CPP builds), and the trust
// checks of the TLS inside libunity.
//
// UnityWebRequest asks one method about every server certificate:
// UnityEngine.Networking.CertificateHandler.ValidateCertificateNative(byte[]), a non-virtual method
// of the base class that libunity invokes through its MethodInfo and that forwards to the virtual
// ValidateCertificate the game overrides. The MethodInfo's first word is the code pointer the
// runtime calls (IL2CPP has kept `methodPointer` first in every version), so pointing it at a
// function that returns true accepts the certificate for every handler, whatever the subclass. The
// MethodInfo is found through libil2cpp's exported reflection API once the runtime is up; the
// write is one pointer in heap memory, like the RELRO table swaps.
namespace ph::unity_il2cpp {

PatternResult install(const got::Library& lib);

// UnityWebRequest's own trust check, in every kind of Unity build (Mono too): the import slot of
// `connect` in libunity.so, whose wrapper looks for curl's UnityTls table before the first handshake.
extern void* orig_connect;
int connect_hook(int fd, const sockaddr* address, socklen_t length);

// Swaps the verify entry of every UnityTls table in libunity's zero-initialized data and returns how
// many are swapped now. Exposed for the host test.
int patch_unity_tables(const got::Library& unity);

// Exposed for the host test: the address of the static that il2cpp_unity_install_unitytls_interface
// (at `install`, possibly a `b` thunk) stores its argument in, or nullptr for any other code shape.
void* interface_static(const void* install);

// libil2cpp's exported reflection API, as far as the search below uses it.
struct Reflection {
    void** (*domain_get_assemblies)(const void* domain, size_t* size);
    void* (*assembly_get_image)(const void* assembly);
    size_t (*image_get_class_count)(const void* image);
    void* (*image_get_class)(const void* image, size_t index);
    const char* (*class_get_name)(void* klass);
    void* (*class_get_parent)(void* klass);
    void* (*class_get_interfaces)(void* klass, void** iter);
    void* (*class_get_methods)(void* klass, void** iter);
    const char* (*method_get_name)(const void* method);
    uint32_t (*method_get_param_count)(const void* method);
    void* (*runtime_invoke)(const void* method, void* obj, void** params, void** exc);
    bool (*class_is_inited)(const void* klass);  // may be null
};

// TLS written in C# (BouncyCastle, under any namespace a plugin moved it to). Such a client has no
// verdict of its own: it hands the server's certificate to the app's
// TlsAuthentication.NotifyServerCertificate, which refuses by throwing. Every implementation gets a
// wrapper that runs the original and drops what it throws, so whatever else it does still happens.
// Returns how many implementations were wrapped. Exposed for the host test.
int patch_csharp_tls(const Reflection& api);

}  // namespace ph::unity_il2cpp
