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

// Libraries register their native methods from a table of {name, signature, function}, JNI's
// JNINativeMethod, that sits in their data pages. Pointing a row somewhere else between the library's
// load and its JNI_OnLoad replaces that one native method, whatever the Java class is called.
namespace ph::jni_table {

// The function member of the one row whose name and signature `match` accepts, or nullptr when no row
// does, or more than one: never a guess.
void** find_method(const got::Library& lib, bool (*match)(const char* name, const char* signature));

}  // namespace ph::jni_table
