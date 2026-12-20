// SPDX-License-Identifier: GPL-3.0-or-later
// pinning-haters — Zygisk-based TLS certificate pinning bypass for Android.
// Copyright (C) 2026 morkin1792 and contributors.
//
// This program is free software: you can redistribute it and/or modify it under the terms of the
// GNU General Public License as published by the Free Software Foundation, either version 3 of the
// License, or (at your option) any later version. This program is distributed WITHOUT ANY WARRANTY;
// see <https://www.gnu.org/licenses/> for details.
#pragma once

#include "../got/got_hook.h"
#include "../hooks/targets.h"

// Unity games built with IL2CPP: C# pinning written as a CertificateHandler subclass.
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

// Exposed for the host test: the address of the static that il2cpp_unity_install_unitytls_interface
// (at `install`, possibly a `b` thunk) stores its argument in, or nullptr for any other code shape.
void* interface_static(const void* install);

}  // namespace ph::unity_il2cpp
