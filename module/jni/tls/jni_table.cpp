// SPDX-License-Identifier: GPL-3.0-or-later
// pinning-haters — Zygisk-based TLS certificate pinning bypass for Android.
// Copyright (C) 2026 morkin1792 and contributors.
//
// This program is free software: you can redistribute it and/or modify it under the terms of the
// GNU General Public License as published by the Free Software Foundation, either version 3 of the
// License, or (at your option) any later version. This program is distributed WITHOUT ANY WARRANTY;
// see <https://www.gnu.org/licenses/> for details.
#include "jni_table.h"

#include <elf.h>
#include <link.h>
#include <string.h>

namespace ph::jni_table {

namespace {

// The file-backed part of the segment that holds `a` and has `flags`, from `a` on; 0 when none does.
size_t bytes_left(const got::Library& lib, uintptr_t a, uint32_t flags) {
    for (uint16_t i = 0; i < lib.phnum; i++) {
        const ElfW(Phdr)& p = lib.phdr[i];
        const uintptr_t start = lib.bias + p.p_vaddr;
        if (p.p_type == PT_LOAD && (p.p_flags & flags) == flags && a >= start && a - start < p.p_filesz)
            return p.p_filesz - (a - start);
    }
    return 0;
}

const char* string_at(const got::Library& lib, uintptr_t a) {
    const size_t left = bytes_left(lib, a, PF_R);
    const auto* s = reinterpret_cast<const char*>(a);
    return left && memchr(s, '\0', left) ? s : nullptr;
}

}  // namespace

void** find_method(const got::Library& lib, bool (*match)(const char* name, const char* signature)) {
    void** found = nullptr;
    for (uint16_t i = 0; i < lib.phnum; i++) {
        const ElfW(Phdr)& p = lib.phdr[i];
        if (p.p_type != PT_LOAD || !(p.p_flags & PF_W)) continue;  // includes what becomes RELRO
        const uintptr_t start = lib.bias + p.p_vaddr;
        for (uintptr_t a = (start + 7) & ~uintptr_t{7}; a + 24 <= start + p.p_filesz; a += 8) {
            auto* row = reinterpret_cast<uintptr_t*>(a);
            const char* signature = string_at(lib, row[1]);
            if (!signature || *signature != '(') continue;
            const char* name = string_at(lib, row[0]);
            if (!name || !match(name, signature)) continue;
            // Code of this library, or what an earlier look put there.
            if (!bytes_left(lib, row[2], PF_X) && !got::is_hooked(reinterpret_cast<void**>(&row[2]))) continue;
            if (found) return nullptr;
            found = reinterpret_cast<void**>(&row[2]);
        }
    }
    return found;
}

}  // namespace ph::jni_table
