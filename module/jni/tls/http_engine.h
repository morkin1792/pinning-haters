// SPDX-License-Identifier: GPL-3.0-or-later
// pinning-haters — Zygisk-based TLS certificate pinning bypass for Android.
// Copyright (C) 2026 morkin1792 and contributors.
//
// This program is free software: you can redistribute it and/or modify it under the terms of the
// GNU General Public License as published by the Free Software Foundation, either version 3 of the
// License, or (at your option) any later version. This program is distributed WITHOUT ANY WARRANTY;
// see <https://www.gnu.org/licenses/> for details.
#pragma once

#include <jni.h>
#include <stddef.h>
#include <stdint.h>

#include "../got/got_hook.h"
#include "../hooks/targets.h"

// android.net.http.HttpEngine: the Cronet that ships inside Android (Tethering module; Android 14, and
// older releases whose module Google Play updated). Its Java code is on the boot class path, compiled
// ahead of time, so the DEX patches that cover an app's own Cronet never see it. Two parts replace them:
//
// - Trust: Cronet asks a second, "test" trust store when the system one refuses a chain. The companion
//   hands over the interception CA with its Decision and add_roots puts it there through JNI, before
//   any app code runs. The normal check keeps running, so every other certificate is judged as before.
// - Pins (CronetEngine.Builder.addPublicKeyPins): the Java side passes each pin to one native method,
//   and the library registers its native methods from a table in RELRO. The table entry is pointed at
//   a function that does nothing, between the library's load and its JNI_OnLoad. Android 17 loads the
//   library in Zygote, before this module runs: there the method is registered again at start-up.
//
// An app's own Cronet, or the one Google Play Services hands to apps, is the same library with the same
// table, so the pins part serves it too: an app's shrinker may fold the Java pin methods into the app's
// own code, where no DEX patch can find them, and the table does not change with that. Its trust part
// is a DEX patch (the `chromium` rows).
namespace ph::http_engine {

// `cas` is [uint32 len][DER]... (may be empty). Called once, after specialization and before install().
// The outcome is reported when the app loads the library: most apps never do.
// With a library that Zygote loaded it also takes care of the pins.
void add_roots(JNIEnv* env, const uint8_t* cas, size_t size);

// Exposed for the host test: registers the do-nothing pin method over the one `lib` registered.
bool register_add_pkp(JNIEnv* env, const got::Library& lib);

PatternResult install(const got::Library& lib);             // Android's own copy
PatternResult install_app_cronet(const got::Library& lib);  // any other copy

// Exposed for the host test: the code pointer of the pin method's entry in the JNI registration table
// (JNINativeMethod is {name, signature, fnPtr}), or nullptr unless exactly one entry qualifies.
void** locate_add_pkp_slot(const got::Library& lib);

}  // namespace ph::http_engine
