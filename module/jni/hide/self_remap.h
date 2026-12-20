// SPDX-License-Identifier: GPL-3.0-or-later
// pinning-haters — Zygisk-based TLS certificate pinning bypass for Android.
// Copyright (C) 2026 morkin1792 and contributors.
//
// This program is free software: you can redistribute it and/or modify it under the terms of the
// GNU General Public License as published by the Free Software Foundation, either version 3 of the
// License, or (at your option) any later version. This program is distributed WITHOUT ANY WARRANTY;
// see <https://www.gnu.org/licenses/> for details.
#pragma once

// Re-maps this module's own pages into anonymous memory so /proc/self/maps no longer names
// /data/adb/modules/pinning_haters/zygisk/arm64-v8a.so. Same addresses, same bytes, same
// protections: every GOT slot that points into us keeps working. Nothing outside our own mapping
// is touched, and no libc hook is involved; the technique is Magisk Zygisk's own remap_all().
// remap_library_at does the same for the host's library. What neither hides: anonymous executable
// memory as such, and, when bionic's linker loaded us, the soinfo entry dl_iterate_phdr reports.
namespace ph::hide {

// Returns the number of mappings replaced, 0 on failure (logged; the module keeps working).
int remap_self();

// The same for every private mapping of the library that contains `addr`: the module passes an
// address inside the Zygisk host (where the host called into us from), so this is the host's own
// library (Zygisk Next's libzygisk.so), named by path in /proc/self/maps in a process where a
// module stays loaded; untargeted processes never have it. Only that one library: other modules'
// libraries are theirs to hide, and their writable data could change under a copy. Shared
// mappings are left alone. Returns the number of mappings replaced.
// The library's path must start with `required_prefix` (the module passes "/data/adb/").
int remap_library_at(const void* addr, const char* required_prefix);

}  // namespace ph::hide
