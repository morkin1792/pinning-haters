// SPDX-License-Identifier: GPL-3.0-or-later
// pinning-haters — Zygisk-based TLS certificate pinning bypass for Android.
// Copyright (C) 2026 morkin1792 and contributors.
//
// This program is free software: you can redistribute it and/or modify it under the terms of the
// GNU General Public License as published by the Free Software Foundation, either version 3 of the
// License, or (at your option) any later version. This program is distributed WITHOUT ANY WARRANTY;
// see <https://www.gnu.org/licenses/> for details.
#pragma once

#include "../hooks/targets.h"
#include "dex_parser.h"

// Pure bytes-to-bytes transformation; no memory protection, no logging. The caller (dex_intercept
// on device, the unit test on the host) owns the pages.
namespace ph::dex {

enum class PatchResult : uint8_t {
    OK,
    CLASS_ABSENT,   // no class of the row's name defines a method of its name: most apps, most rows
    METHOD_ABSENT,  // it does, but not this overload (library version difference)
    NO_CODE,        // abstract or native
    TOO_SMALL,      // insns_size < units needed (never for real methods; guarded anyway)
    NO_REGISTERS,   // registers/ins/outs too small for the template
    NO_CALLEE,      // INTERCEPTOR_PROCEED / RETURN_OK_RESULT / CHROMIUM_TRUST_LEAF: the DEX lacks a method, field or type the template needs
    MALFORMED,      // DEX structure out of bounds; ART's verifier will reject it too
};
const char* patch_result_name(PatchResult r);

// A template instruction that cannot throw: a legal place to park a try range.
struct SafeSlot {
    uint16_t addr;
    uint16_t len;
};

// Every template leaves the method's tries[]/handlers in place but moves each try range onto
// something that never throws — the template's own non-throwing instructions (`safe`, ascending)
// first, then one nop each on the tail — and points every handler address that fell inside the
// template at the first safe slot. Call before the program is written (it reads only insns_size and
// fails before writing anything), so a failure leaves the method untouched. Fails with TOO_SMALL when
// the tries outnumber safe slots plus tail nops, MALFORMED on bad encoding.
PatchResult relocate_tries(CodeItem* code, size_t bytes_available, size_t program_units, const SafeSlot* safe,
                           size_t safe_count);

// Writes the replacement over the first code units and nop-fills the rest of insns[]. insns_size,
// tries and handlers are untouched, so the code item stays structurally identical.
PatchResult patch_code_item(CodeItem* code, size_t bytes_available, ReplacementKind kind);

// `return new Result(Status.OK, null)`; the type, the static field and the constructor index the DEX
// being patched.
PatchResult patch_code_item_ok_result(CodeItem* code, size_t bytes_available, uint32_t result_type,
                                      uint32_t ok_field, uint32_t ctor_method);

// Chromium: `addTestRoot(args[0][0]); return inner(args...)`. add_root_method takes ([B)V; inner_method
// has the patched method's own signature; both are static and index this DEX. Scratch is v0 when
// the method has a free local; otherwise, if `last_param_droppable`, the last parameter register is
// used and passed to the inner call as null (the 5-argument form's sctList).
// With `holder`, inner_method is an instance method instead, called on `holder.field.get()`; that takes
// a free local.
struct ChromiumHolder {
    uint32_t field;  // static field id
    uint32_t get;    // method id, no arguments, returns the object inner_method is called on
};
PatchResult patch_code_item_chromium(CodeItem* code, size_t bytes_available, uint32_t add_root_method,
                                     uint32_t inner_method, bool last_param_droppable,
                                     const ChromiumHolder* holder = nullptr);

// `return chain.proceed(chain.request())` for an intercept(Chain) body. request_method and
// proceed_method are method_ids indices in the same DEX (dex::View::find_method).
PatchResult patch_code_item_interceptor(CodeItem* code, size_t bytes_available, uint32_t request_method,
                                        uint32_t proceed_method);

// What a row found in one DEX. A row with a class matches that class in any package: tools that shade
// a library into an SDK or rebuild it for a vendor move it to another package and keep the simple
// class names, so `Lokhttp3/CertificatePinner;` also names `Lcom/vendor/okhttp3/CertificatePinner;`.
// A row without one matches every class that defines the method.
struct TargetMatch {
    int classes = 0;  // classes with the row's name that define a method of the row's name
    int methods = 0;  // of their methods, those with the row's signature
    int patched = 0;
    PatchResult result = PatchResult::CLASS_ABSENT;  // OK, or the first reason a match was not patched
};

// Finds the row's methods and, with `write`, patches them. Without it nothing is touched: that is the
// test for whether a DEX is worth making writable. Costs one binary search when the DEX has no method
// of that name, one pass over method_ids otherwise.
TargetMatch match_target(const View& view, const JavaTarget& target, bool write);
inline PatchResult patch_target(const View& view, const JavaTarget& target) {
    return match_target(view, target, true).result;
}

// Patches every method of this DEX that matches `target` (see AnchorTarget) and returns how many.
// Methods a named row already patched no longer load the string and are not counted again; nor is a
// method whose calls were already dropped.
int patch_anchored(const View& view, const AnchorTarget& target);
// Does the DEX carry a string the anchor keys on (and, for DROP_CALL, refer to the callee)? A few
// binary searches; the cheap test that decides whether a DEX with no named target class is worth making writable at all.
bool anchor_present(const View& view, const AnchorTarget& target);


// Length in 16-bit units of the instruction at units[0] (`remaining` units left), payloads included.
size_t insn_units(const uint16_t* units, size_t remaining);

}  // namespace ph::dex
