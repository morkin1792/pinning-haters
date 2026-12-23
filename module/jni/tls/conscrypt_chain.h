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

// real_chain for a Conscrypt the app brings along (its own copy, or the one Play services installs).
// BoringSSL is linked into the library, so there is no import to hook as in Android's Conscrypt. The
// Java side asks for the peer's certificates through one native method, though, and the DEX patch on
// verifyCertificateChain makes it ask after every handshake. That method is swapped in the library's
// registration table, before the library registers it (jni_table.h).
namespace ph::conscrypt_chain {

PatternResult install(const got::Library& lib);

// Exposed for the host test.
void** locate_slot(const got::Library& lib);

}  // namespace ph::conscrypt_chain
