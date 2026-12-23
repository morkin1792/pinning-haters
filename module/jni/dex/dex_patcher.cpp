// SPDX-License-Identifier: GPL-3.0-or-later
// pinning-haters — Zygisk-based TLS certificate pinning bypass for Android.
// Copyright (C) 2026 morkin1792 and contributors.
//
// This program is free software: you can redistribute it and/or modify it under the terms of the
// GNU General Public License as published by the Free Software Foundation, either version 3 of the
// License, or (at your option) any later version. This program is distributed WITHOUT ANY WARRANTY;
// see <https://www.gnu.org/licenses/> for details.
#include "dex_patcher.h"

#include <string.h>

#include <string>

namespace ph::dex {

namespace {

struct Template {
    uint16_t units[2];
    uint8_t count;
    uint8_t registers_needed;
};

Template template_for(ReplacementKind kind) {
    switch (kind) {
        case ReplacementKind::RETURN_VOID: return {{RETURN_VOID_UNIT, 0}, 1, 0};
        case ReplacementKind::RETURN_TRUE: return {{CONST4_V0_1_UNIT, RETURN_V0_UNIT}, 2, 1};
        case ReplacementKind::RETURN_FALSE: return {{CONST4_V0_0_UNIT, RETURN_V0_UNIT}, 2, 1};
        case ReplacementKind::RETURN_THIS: break;  // needs the code item: see patch_code_item
        case ReplacementKind::INTERCEPTOR_PROCEED:
        case ReplacementKind::RETURN_OK_RESULT:
        case ReplacementKind::CHROMIUM_TRUST_LEAF:
        case ReplacementKind::DROP_CALL: break;  // handled by their own functions
    }
    return {{RETURN_VOID_UNIT, 0}, 1, 0};
}

// Does the proto return void and take `first_param` first?
bool anchor_shape(const View& v, uint32_t proto_idx, const char* first_param) {
    if (proto_idx >= v.hdr->proto_ids_size) return false;
    const auto* protos = v.at<ProtoId>(v.hdr->proto_ids_off, v.hdr->proto_ids_size);
    if (!protos || protos[proto_idx].parameters_off == 0) return false;
    const char* ret = v.type_descriptor(protos[proto_idx].return_type_idx);
    if (!ret || strcmp(ret, "V") != 0) return false;
    const auto* list = v.at<TypeList>(protos[proto_idx].parameters_off);
    if (!list || list->size == 0) return false;
    const auto* types = v.at<uint16_t>(protos[proto_idx].parameters_off + sizeof(TypeList), list->size);
    const char* first = types ? v.type_descriptor(types[0]) : nullptr;
    return first && strcmp(first, first_param) == 0;
}

// Does the method load a string whose index is in [lo, hi)? Walks whole instructions, so an operand
// that happens to look like const-string is never taken for one.
bool loads_string_in(const CodeItem* code, size_t bytes_available, uint32_t lo, uint32_t hi) {
    if (bytes_available < sizeof(CodeItem)) return false;
    const size_t units = code->insns_size;
    if (units > (bytes_available - sizeof(CodeItem)) / sizeof(uint16_t)) return false;
    const uint16_t* insns = insns_of(code);
    for (size_t i = 0; i < units;) {
        const size_t n = insn_units(insns + i, units - i);
        if (n == 0 || n > units - i) return false;
        const uint8_t op = insns[i] & 0xff;
        uint32_t idx = UINT32_MAX;
        if (op == OPCODE_CONST_STRING && n == 2) idx = insns[i + 1];
        else if (op == OPCODE_CONST_STRING_JUMBO && n == 3) idx = insns[i + 1] | (uint32_t{insns[i + 2]} << 16);
        if (idx >= lo && idx < hi) return true;
        i += n;
    }
    return false;
}

// Turns every interface call to `method` into nops and returns how many there were. The caller has
// walked the same code with loads_string_in, so the instruction lengths add up.
int drop_calls(CodeItem* code, uint32_t method) {
    const size_t units = code->insns_size;
    uint16_t* insns = insns_of(code);
    int dropped = 0;
    for (size_t i = 0; i < units;) {
        const size_t n = insn_units(insns + i, units - i);
        const uint8_t op = insns[i] & 0xff;
        if ((op == OPCODE_INVOKE_INTERFACE || op == OPCODE_INVOKE_INTERFACE_RANGE) && n == 3 && insns[i + 1] == method) {
            insns[i] = insns[i + 1] = insns[i + 2] = OP_NOP;
            dropped++;
        }
        i += n;
    }
    return dropped;
}

// [lo, end) of the string ids that start with `prefix`. string_ids are sorted, so the strings sharing
// an ASCII prefix are one contiguous run; an empty range is the usual answer, after one binary search.
bool prefix_range(const View& v, const char* prefix, uint32_t* lo_out, uint32_t* end_out) {
    const size_t plen = strlen(prefix);
    uint32_t lo = 0, hi = v.hdr->string_ids_size;
    while (lo < hi) {
        const uint32_t mid = lo + (hi - lo) / 2;
        const char* s = v.string_data(mid);
        if (!s) return false;
        if (strncmp(s, prefix, plen) < 0) lo = mid + 1;
        else hi = mid;
    }
    uint32_t end = lo;
    for (const char* s; end < v.hdr->string_ids_size && (s = v.string_data(end)) && strncmp(s, prefix, plen) == 0;) end++;
    *lo_out = lo;
    *end_out = end;
    return end > lo;
}
}  // namespace

bool anchor_present(const View& v, const AnchorTarget& target) {
    uint32_t lo, end;
    return prefix_range(v, target.string_prefix, &lo, &end) &&
           (target.replacement != ReplacementKind::DROP_CALL ||
            v.find_method(target.callee_class, target.callee_name, target.callee_signature) >= 0);
}

int patch_anchored(const View& v, const AnchorTarget& target) {
    const bool drop = target.replacement == ReplacementKind::DROP_CALL;
    if (!drop && target.replacement != ReplacementKind::RETURN_VOID) return 0;
    uint32_t lo, end;
    if (!prefix_range(v, target.string_prefix, &lo, &end)) return 0;
    const int32_t callee = drop ? v.find_method(target.callee_class, target.callee_name, target.callee_signature) : -1;
    if (drop && callee < 0) return 0;

    const auto* defs = v.at<ClassDef>(v.hdr->class_defs_off, v.hdr->class_defs_size);
    if (!defs) return 0;
    int patched = 0;
    for (uint32_t c = 0; c < v.hdr->class_defs_size; c++) {
        for_each_method(v, defs[c], [&](const EncodedMethod& m) {
            if (m.code_off == 0 || (m.access_flags & (ACC_NATIVE | ACC_ABSTRACT))) return true;
            const MethodId* id = v.method_id(m.method_idx);
            auto* code = const_cast<CodeItem*>(v.at<CodeItem>(m.code_off));
            if (!id || !code || (!drop && !anchor_shape(v, id->proto_idx, target.first_param))) return true;
            if (!loads_string_in(code, v.available_from(m.code_off), lo, end)) return true;
            if (drop) {
                if (drop_calls(code, static_cast<uint32_t>(callee)) > 0) patched++;
                return true;
            }
            if (patch_code_item(code, v.available_from(m.code_off), target.replacement) == PatchResult::OK) patched++;
            return true;
        });
    }
    return patched;
}

const char* patch_result_name(PatchResult r) {
    switch (r) {
        case PatchResult::OK: return "ok";
        case PatchResult::CLASS_ABSENT: return "class_absent";
        case PatchResult::METHOD_ABSENT: return "method_absent";
        case PatchResult::NO_CODE: return "no_code";
        case PatchResult::TOO_SMALL: return "too_small";
        case PatchResult::NO_REGISTERS: return "no_registers";
        case PatchResult::NO_CALLEE: return "no_callee";
        case PatchResult::MALFORMED: return "malformed";
    }
    return "?";
}


namespace {

// Rewrites a ULEB128 in place with the same byte length (non-canonical padding is legal).
void rewrite_uleb128(uint8_t* at, size_t len, uint32_t value) {
    for (size_t i = 0; i < len; i++) {
        uint8_t byte = value & 0x7f;
        value >>= 7;
        if (i + 1 < len) byte |= 0x80;
        at[i] = byte;
    }
}

}  // namespace

// Why this exists: the method verifier walks tries[] and the handler list before anything else and
// rejects the class outright when a try start/end or a handler address is not an instruction
// boundary ("exception handler starts at bad address"). Our templates are shorter than the method
// they replace, so any such address inside the template's span now points mid-instruction, and
// any that lands on a boundary would make the verifier simulate the rest of the template from
// there with whatever register state the try block had. Moving each try range onto the nop tail
// makes the handlers unreachable (nops never throw) and keeps every address on a nop. Nothing
// changes size: tries_size, the handler list layout and insns_size are untouched.
PatchResult relocate_tries(CodeItem* code, size_t bytes_available, size_t program_units, const SafeSlot* safe,
                           size_t safe_count) {
    const size_t units = code->insns_size;
    const uint16_t tries_size = code->tries_size;
    if (tries_size == 0) return PatchResult::OK;
    const size_t tail = units > program_units ? units - program_units : 0;
    if (safe_count == 0 || size_t{tries_size} > safe_count + tail) return PatchResult::TOO_SMALL;

    auto* base = reinterpret_cast<uint8_t*>(code);
    const uint8_t* end = base + bytes_available;
    size_t off = sizeof(CodeItem) + units * sizeof(uint16_t);
    if (units & 1) off += 2;  // tries[] is 4-byte aligned
    if (off + size_t{tries_size} * sizeof(TryItem) > bytes_available) return PatchResult::MALFORMED;
    auto* tries = reinterpret_cast<TryItem*>(base + off);
    uint8_t* handlers = base + off + size_t{tries_size} * sizeof(TryItem);

    // Walk the encoded_catch_handler_list first so a malformed one leaves the code item untouched.
    const uint8_t* p = handlers;
    uint32_t list_size;
    if (!read_uleb128(&p, end, &list_size)) return PatchResult::MALFORMED;
    struct Fix {
        uint8_t* at;
        size_t len;
    };
    Fix fixes[64];
    size_t fix_count = 0;
    for (uint32_t h = 0; h < list_size; h++) {
        int32_t count;
        if (!read_sleb128(&p, end, &count)) return PatchResult::MALFORMED;
        const uint32_t pairs = count < 0 ? static_cast<uint32_t>(-count) : static_cast<uint32_t>(count);
        for (uint32_t i = 0; i <= pairs; i++) {
            if (i == pairs && count > 0) break;  // no catch-all
            if (i < pairs) {
                uint32_t type_idx;
                if (!read_uleb128(&p, end, &type_idx)) return PatchResult::MALFORMED;
            }
            uint8_t* addr_at = const_cast<uint8_t*>(p);
            uint32_t addr;
            if (!read_uleb128(&p, end, &addr)) return PatchResult::MALFORMED;
            if (addr < program_units) {
                if (fix_count == sizeof(fixes) / sizeof(fixes[0])) return PatchResult::MALFORMED;
                fixes[fix_count++] = {addr_at, static_cast<size_t>(p - addr_at)};
            }
        }
    }
    for (size_t i = 0; i < fix_count; i++) rewrite_uleb128(fixes[i].at, fixes[i].len, safe[0].addr);
    // Ascending start addresses: template slots come before the tail.
    for (uint16_t i = 0; i < tries_size; i++) {
        if (i < safe_count) {
            tries[i].start_addr = safe[i].addr;
            tries[i].insn_count = safe[i].len;
        } else {
            tries[i].start_addr = static_cast<uint32_t>(program_units + (i - safe_count));
            tries[i].insn_count = 1;
        }
    }
    return PatchResult::OK;
}

PatchResult patch_code_item(CodeItem* code, size_t bytes_available, ReplacementKind kind) {
    if (bytes_available < sizeof(CodeItem)) return PatchResult::MALFORMED;
    const size_t units = code->insns_size;
    if (units > (bytes_available - sizeof(CodeItem)) / sizeof(uint16_t)) return PatchResult::MALFORMED;
    Template t = template_for(kind);
    if (kind == ReplacementKind::RETURN_THIS) {
        // `this` is the first incoming argument, and arguments occupy the last ins_size registers.
        const unsigned self = code->registers_size - code->ins_size;
        if (code->ins_size == 0 || code->ins_size > code->registers_size || self > 0xff) return PatchResult::NO_REGISTERS;
        t = {{unit_11x(OPCODE_RETURN_OBJECT, static_cast<uint8_t>(self)), 0}, 1, 1};
    }
    if (units < t.count) return PatchResult::TOO_SMALL;
    if (code->registers_size < t.registers_needed) return PatchResult::NO_REGISTERS;

    // Neither const/4 nor any return instruction can throw.
    const SafeSlot safe[2] = {{0, 1}, {1, 1}};
    // tries[] and the handler list first: relocate_tries fails before it writes anything, and the
    // program must not land over a method whose try ranges still point into the old code.
    if (const PatchResult r = relocate_tries(code, bytes_available, t.count, safe, t.count); r != PatchResult::OK) return r;
    uint16_t* insns = insns_of(code);
    memcpy(insns, t.units, t.count * sizeof(uint16_t));
    // The method verifier sweeps every code unit up to insns_size, not just the reachable ones. A
    // 2-byte return landing on the first half of what used to be a 4-byte instruction would leave
    // its second half decoding as garbage, so everything after the replacement becomes nop. That
    // also keeps every try/catch address on an instruction boundary without touching tries[].
    for (size_t i = t.count; i < units; i++) insns[i] = OP_NOP;
    return PatchResult::OK;
}

PatchResult patch_code_item_interceptor(CodeItem* code, size_t bytes_available, uint32_t request_method,
                                        uint32_t proceed_method) {
    if (bytes_available < sizeof(CodeItem)) return PatchResult::MALFORMED;
    const size_t units = code->insns_size;
    if (units > (bytes_available - sizeof(CodeItem)) / sizeof(uint16_t)) return PatchResult::MALFORMED;
    if (units < INTERCEPTOR_PROCEED_UNITS) return PatchResult::TOO_SMALL;
    // v0/v1 are scratch, `this` and `chain` are the two ins (p0, p1), and the verifier insists that
    // outs_size covers the widest invoke (proceed takes 2 registers). Any real intercept() already
    // calls chain.proceed(request), so outs_size >= 2 holds whenever the method is what we think.
    if (code->registers_size < 2 || code->ins_size < 2 || code->outs_size < 2) return PatchResult::NO_REGISTERS;
    if (request_method > 0xffff || proceed_method > 0xffff) return PatchResult::NO_CALLEE;
    const uint16_t chain = static_cast<uint16_t>(code->registers_size - code->ins_size + 1);  // p1

    // /range forms throughout: register numbers above v15 do not fit the 4-bit 35c encoding.
    const uint16_t program[INTERCEPTOR_PROCEED_UNITS] = {
        unit_11x(OPCODE_MOVE_OBJECT_FROM16, 0), chain,                                          // move-object/from16 v0, p1
        unit_11x(OPCODE_INVOKE_INTERFACE_RANGE, 1), static_cast<uint16_t>(request_method), 0,  // invoke-interface/range {v0}, request()
        unit_11x(OPCODE_MOVE_RESULT_OBJECT, 1),                                                 // move-result-object v1
        unit_11x(OPCODE_INVOKE_INTERFACE_RANGE, 2), static_cast<uint16_t>(proceed_method), 0,  // invoke-interface/range {v0..v1}, proceed(Request)
        unit_11x(OPCODE_MOVE_RESULT_OBJECT, 0),                                                 // move-result-object v0
        RETURN_OBJECT_V0_UNIT,                                                                  // return-object v0
    };
    // move-object/from16, the two move-result-object and return-object cannot throw.
    const SafeSlot safe[4] = {{0, 2}, {5, 1}, {9, 1}, {10, 1}};
    // tries[] and the handler list first: relocate_tries fails before it writes anything, and the
    // program must not land over a method whose try ranges still point into the old code.
    if (const PatchResult r = relocate_tries(code, bytes_available, INTERCEPTOR_PROCEED_UNITS, safe, 4); r != PatchResult::OK) return r;
    uint16_t* insns = insns_of(code);
    memcpy(insns, program, sizeof(program));
    for (size_t i = INTERCEPTOR_PROCEED_UNITS; i < units; i++) insns[i] = OP_NOP;
    return PatchResult::OK;
}

PatchResult patch_code_item_ok_result(CodeItem* code, size_t bytes_available, uint32_t result_type,
                                      uint32_t ok_field, uint32_t ctor_method) {
    if (bytes_available < sizeof(CodeItem)) return PatchResult::MALFORMED;
    const size_t units = code->insns_size;
    if (units > (bytes_available - sizeof(CodeItem)) / sizeof(uint16_t)) return PatchResult::MALFORMED;
    if (units < RETURN_OK_RESULT_UNITS) return PatchResult::TOO_SMALL;
    if (code->registers_size < 3 || code->outs_size < 3) return PatchResult::NO_REGISTERS;  // `this`, status, message
    if (result_type > 0xffff || ok_field > 0xffff || ctor_method > 0xffff) return PatchResult::NO_CALLEE;

    const uint16_t program[RETURN_OK_RESULT_UNITS] = {
        unit_11x(OPCODE_NEW_INSTANCE, 0), static_cast<uint16_t>(result_type),              // new-instance v0, Result
        unit_11x(OPCODE_SGET_OBJECT, 1), static_cast<uint16_t>(ok_field),                  // sget-object v1, Status.OK
        unit_11n(OPCODE_CONST_4, 2, 0),                                                    // const/4 v2, #0
        unit_11x(OPCODE_INVOKE_DIRECT_RANGE, 3), static_cast<uint16_t>(ctor_method), 0,  // invoke-direct/range {v0..v2}, <init>
        RETURN_OBJECT_V0_UNIT,                                                             // return-object v0
    };
    // const/4 and return-object cannot throw.
    const SafeSlot safe[2] = {{4, 1}, {8, 1}};
    // tries[] and the handler list first: relocate_tries fails before it writes anything, and the
    // program must not land over a method whose try ranges still point into the old code.
    if (const PatchResult r = relocate_tries(code, bytes_available, RETURN_OK_RESULT_UNITS, safe, 2); r != PatchResult::OK) return r;
    uint16_t* insns = insns_of(code);
    memcpy(insns, program, sizeof(program));
    for (size_t i = RETURN_OK_RESULT_UNITS; i < units; i++) insns[i] = OP_NOP;
    return PatchResult::OK;
}

PatchResult patch_code_item_chromium(CodeItem* code, size_t bytes_available, uint32_t add_root_method,
                                     uint32_t inner_method, bool last_param_droppable, const ChromiumHolder* holder) {
    if (bytes_available < sizeof(CodeItem)) return PatchResult::MALFORMED;
    const size_t units = code->insns_size;
    if (units > (bytes_available - sizeof(CodeItem)) / sizeof(uint16_t)) return PatchResult::MALFORMED;
    const uint16_t ins = code->ins_size;
    // The inner call re-passes every parameter, and the original method's own call to the inner
    // verifier already forced outs_size >= ins.
    if (ins < 1 || ins > 255 || code->registers_size < ins || code->outs_size < ins) return PatchResult::NO_REGISTERS;
    if (add_root_method > 0xffff || inner_method > 0xffff) return PatchResult::NO_CALLEE;
    const uint16_t p0 = static_cast<uint16_t>(code->registers_size - ins);
    if (p0 > 255) return PatchResult::NO_REGISTERS;  // aget-object takes 8-bit registers

    // R8 gives this method no locals at all (registers == ins), so the scratch register is the last
    // parameter, which the 5-argument form may legitimately pass as null (sctList).
    // An instance call takes its object in the register right before the first parameter.
    const bool free_local = code->registers_size > ins;
    if (!free_local && (!last_param_droppable || holder)) return PatchResult::NO_REGISTERS;
    if (holder && (code->outs_size <= ins || ins == 255)) return PatchResult::NO_REGISTERS;
    if (holder && (holder->field > 0xffff || holder->get > 0xffff)) return PatchResult::NO_CALLEE;
    const uint16_t scratch = holder ? static_cast<uint16_t>(p0 - 1) : free_local ? 0 : static_cast<uint16_t>(code->registers_size - 1);
    if (scratch > 15) return PatchResult::NO_REGISTERS;  // const/4 takes 4-bit registers
    const uint16_t result = free_local ? scratch : p0;
    const size_t n = holder ? 17 : free_local ? 11 : 12;
    if (units < n) return PatchResult::TOO_SMALL;

    uint16_t program[CHROMIUM_TRUST_LEAF_MAX_UNITS];
    size_t k = 0;
    program[k++] = unit_11n(OPCODE_CONST_4, static_cast<uint8_t>(scratch), 0);        // const/4 s, #0
    program[k++] = unit_11x(OPCODE_AGET_OBJECT, static_cast<uint8_t>(scratch));      // aget-object s, p0, s
    program[k++] = static_cast<uint16_t>(p0 | (scratch << 8));
    program[k++] = unit_11x(OPCODE_INVOKE_STATIC_RANGE, 1);                          // addTestRootCertificate(s)
    program[k++] = static_cast<uint16_t>(add_root_method);
    program[k++] = scratch;
    if (!free_local) program[k++] = unit_11n(OPCODE_CONST_4, static_cast<uint8_t>(scratch), 0);  // sctList = null again
    if (holder) {
        program[k++] = unit_11x(OPCODE_SGET_OBJECT, static_cast<uint8_t>(scratch));  // sget-object s, holder
        program[k++] = static_cast<uint16_t>(holder->field);
        program[k++] = unit_11x(OPCODE_INVOKE_VIRTUAL_RANGE, 1);  // s.get()
        program[k++] = static_cast<uint16_t>(holder->get);
        program[k++] = scratch;
        program[k++] = unit_11x(OPCODE_MOVE_RESULT_OBJECT, static_cast<uint8_t>(scratch));  // move-result-object s
        program[k++] = unit_11x(OPCODE_INVOKE_VIRTUAL_RANGE, static_cast<uint8_t>(ins + 1));  // s.inner(p0 .. p_last)
    } else {
        program[k++] = unit_11x(OPCODE_INVOKE_STATIC_RANGE, static_cast<uint8_t>(ins));  // inner(p0 .. p_last)
    }
    program[k++] = static_cast<uint16_t>(inner_method);
    program[k++] = holder ? scratch : p0;
    program[k++] = unit_11x(OPCODE_MOVE_RESULT_OBJECT, static_cast<uint8_t>(result));  // move-result-object
    program[k++] = unit_11x(OPCODE_RETURN_OBJECT, static_cast<uint8_t>(result));       // return-object

    // const/4 (one or two of them), move-result-object (likewise) and return-object cannot throw.
    SafeSlot safe[4];
    size_t safe_count = 0;
    safe[safe_count++] = {0, 1};
    if (!free_local) safe[safe_count++] = {6, 1};
    if (holder) safe[safe_count++] = {11, 1};
    safe[safe_count++] = {static_cast<uint16_t>(k - 2), 1};
    safe[safe_count++] = {static_cast<uint16_t>(k - 1), 1};
    // tries[] and the handler list first: relocate_tries fails before it writes anything, and the
    // program must not land over a method whose try ranges still point into the old code.
    if (const PatchResult r = relocate_tries(code, bytes_available, k, safe, safe_count); r != PatchResult::OK) return r;
    uint16_t* insns = insns_of(code);
    memcpy(insns, program, k * sizeof(uint16_t));
    for (size_t i = k; i < units; i++) insns[i] = OP_NOP;
    return PatchResult::OK;
}

// Dalvik instruction lengths by opcode, in 16-bit units. Same table the DexFileVerifier walks.
size_t insn_units(const uint16_t* units, size_t remaining) {
    static const uint8_t kLen[256] = {
        1, 1, 2, 3, 1, 2, 3, 1, 2, 3, 1, 1, 1, 1, 1, 1,  // 00-0f
        1, 1, 1, 2, 3, 2, 2, 3, 5, 2, 2, 3, 2, 1, 1, 2,  // 10-1f
        2, 1, 2, 2, 3, 3, 3, 1, 1, 2, 3, 3, 3, 2, 2, 2,  // 20-2f
        2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 1, 1,  // 30-3f
        1, 1, 1, 1, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2,  // 40-4f
        2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2,  // 50-5f
        2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 3, 3,  // 60-6f
        3, 3, 3, 1, 3, 3, 3, 3, 3, 1, 1, 1, 1, 1, 1, 1,  // 70-7f
        1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1,  // 80-8f
        2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2,  // 90-9f
        2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2,  // a0-af
        1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1,  // b0-bf
        1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1,  // c0-cf
        2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2,  // d0-df
        2, 2, 2, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1,  // e0-ef
        1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 4, 4, 3, 3, 2, 2,  // f0-ff
    };
    const uint16_t u = units[0];
    const uint8_t op = u & 0xff;
    if (op == 0 && (u >> 8) >= 1 && (u >> 8) <= 3) {  // packed-switch / sparse-switch / fill-array-data payload
        if (remaining < 2) return remaining;
        const size_t size = units[1];
        size_t n;
        if ((u >> 8) == 1) n = size * 2 + 4;
        else if ((u >> 8) == 2) n = size * 4 + 2;
        else {
            if (remaining < 4) return remaining;
            const size_t count = units[2] | (static_cast<size_t>(units[3]) << 16);
            n = (count * size + 1) / 2 + 4;
        }
        return n < remaining ? n : remaining;
    }
    const size_t n = kLen[op];
    return n < remaining ? n : remaining;
}

namespace {

// Compares two type descriptors or two signatures. They are equal when they are the same text, except
// that a library class also equals its copy in another package: same simple name, any path. The
// platform's own types (java.*, javax.*) have no copies.
bool same_or_relocated(const char* want, const char* have) {
    while (*want && *have) {
        if (*want != *have) return false;
        if (*want != 'L') {
            want++;
            have++;
            continue;
        }
        const char* want_end = strchr(want, ';');
        const char* have_end = strchr(have, ';');
        if (!want_end || !have_end) return false;
        const size_t want_len = static_cast<size_t>(want_end - want), have_len = static_cast<size_t>(have_end - have);
        if (want_len != have_len || memcmp(want, have, want_len) != 0) {
            if (strncmp(want, "Ljava", 5) == 0) return false;
            const auto* want_name = static_cast<const char*>(memrchr(want, '/', want_len));
            const auto* have_name = static_cast<const char*>(memrchr(have, '/', have_len));
            if (!want_name || !have_name || want_end - want_name != have_end - have_name ||
                memcmp(want_name, have_name, static_cast<size_t>(want_end - want_name)) != 0)
                return false;
        }
        want = want_end + 1;
        have = have_end + 1;
    }
    return *want == *have;
}

// Newer Chromium keeps two verifier objects, one for the system's roots and one for the test roots, and
// asks the second when the first refuses. R8 may fold the static method that does so into its only
// caller, the method the row names. That body then says where the test verifier is: the last static field
// it reads of the type whose argument-less method returns the object that verifies.
bool find_test_verifier(const View& v, const CodeItem* code, size_t bytes_available, const char* signature,
                        ChromiumHolder* holder, uint32_t* inner) {
    if (bytes_available < sizeof(CodeItem)) return false;
    const size_t units = code->insns_size;
    if (units > (bytes_available - sizeof(CodeItem)) / sizeof(uint16_t)) return false;
    const uint16_t* insns = insns_of(code);
    // Calls fn(opcode, index operand) for every instruction that is a virtual call or reads a static field.
    const auto walk = [&](auto fn) {
        for (size_t i = 0; i < units;) {
            const size_t n = insn_units(insns + i, units - i);
            if (n == 0 || n > units - i) return;
            const uint8_t op = insns[i] & 0xff;
            if (n >= 2 && (op == OPCODE_INVOKE_VIRTUAL || op == OPCODE_INVOKE_VIRTUAL_RANGE || op == OPCODE_SGET_OBJECT))
                fn(op, insns[i + 1]);
            i += n;
        }
    };
    const MethodId* verify = nullptr;
    walk([&](uint8_t op, uint16_t idx) {
        const MethodId* id = op == OPCODE_SGET_OBJECT ? nullptr : v.method_id(idx);
        if (!id || !v.proto_matches(id->proto_idx, signature)) return;
        verify = id;
        *inner = idx;
    });
    const char* verifier = verify ? v.type_descriptor(verify->class_idx) : nullptr;
    if (!verifier) return false;
    const std::string get_signature = std::string("()") + verifier;
    const MethodId* get = nullptr;
    walk([&](uint8_t op, uint16_t idx) {
        const MethodId* id = op == OPCODE_SGET_OBJECT ? nullptr : v.method_id(idx);
        if (!id || !v.proto_matches(id->proto_idx, get_signature.c_str())) return;
        get = id;
        holder->get = idx;
    });
    const auto* fields = v.at<FieldId>(v.hdr->field_ids_off, v.hdr->field_ids_size);
    if (!get || !fields) return false;
    int32_t first = -1, last = -1;
    walk([&](uint8_t op, uint16_t idx) {
        if (op != OPCODE_SGET_OBJECT || idx >= v.hdr->field_ids_size || fields[idx].type_idx != get->class_idx) return;
        if (first < 0) first = idx;
        last = idx;
    });
    if (first == last) return false;  // one verifier only: not the pair this looks for
    holder->field = static_cast<uint32_t>(last);
    return true;
}

// Applies the row's replacement to one method. `cls` and `signature` are the ones found in this DEX,
// which for a relocated copy are not the row's own.
PatchResult patch_method(const View& v, const EncodedMethod& m, const JavaTarget& target, const char* cls,
                         const char* signature) {
    auto* code = const_cast<CodeItem*>(v.at<CodeItem>(m.code_off));
    if (!code) return PatchResult::MALFORMED;
    const size_t available = v.available_from(m.code_off);
    switch (target.replacement) {
        case ReplacementKind::CHROMIUM_TRUST_LEAF: {
            const int32_t add_root = v.find_method(cls, "addTestRootCertificate", "([B)V");
            const int32_t inner = v.find_static_method_by_proto(signature, cls);
            if (add_root < 0) return PatchResult::NO_CALLEE;
            if (inner < 0) {
                ChromiumHolder holder;
                uint32_t verify;
                if (!find_test_verifier(v, code, available, signature, &holder, &verify)) return PatchResult::NO_CALLEE;
                return patch_code_item_chromium(code, available, static_cast<uint32_t>(add_root), verify, false, &holder);
            }
            // Only the 5-argument form ends in a nullable blob (sctList) that may serve as scratch.
            const bool droppable = strstr(signature, "[B[B)") != nullptr;
            return patch_code_item_chromium(code, available, static_cast<uint32_t>(add_root),
                                            static_cast<uint32_t>(inner), droppable);
        }
        case ReplacementKind::RETURN_OK_RESULT: {
            const char* result = strchr(signature, ')');  // the return type ends the signature
            const char* status_end = target.result_ctor ? strchr(target.result_ctor, ';') : nullptr;
            if (!result || !status_end || !target.ok_status) return PatchResult::NO_CALLEE;
            const std::string status(target.result_ctor + 1, status_end + 1);
            const int32_t type_string = v.find_string(++result);
            const int32_t type_idx = type_string < 0 ? -1 : v.find_type(static_cast<uint32_t>(type_string));
            const int32_t field = v.find_field(status.c_str(), target.ok_status, status.c_str());
            const int32_t ctor = v.find_method(result, "<init>", target.result_ctor);
            if (type_idx < 0 || field < 0 || ctor < 0) return PatchResult::NO_CALLEE;
            return patch_code_item_ok_result(code, available, static_cast<uint32_t>(type_idx), static_cast<uint32_t>(field),
                                             static_cast<uint32_t>(ctor));
        }
        case ReplacementKind::INTERCEPTOR_PROCEED: {
            const int32_t request = v.find_method("Lokhttp3/Interceptor$Chain;", "request", "()Lokhttp3/Request;");
            const int32_t proceed =
                v.find_method("Lokhttp3/Interceptor$Chain;", "proceed", "(Lokhttp3/Request;)Lokhttp3/Response;");
            if (request < 0 || proceed < 0) return PatchResult::NO_CALLEE;
            return patch_code_item_interceptor(code, available, static_cast<uint32_t>(request),
                                               static_cast<uint32_t>(proceed));
        }
        default: return patch_code_item(code, available, target.replacement);
    }
}

}  // namespace

TargetMatch match_target(const View& v, const JavaTarget& target, bool write) {
    TargetMatch out;
    const int32_t name = v.find_string(target.method_name);
    const auto* ids = v.at<MethodId>(v.hdr->method_ids_off, v.hdr->method_ids_size);
    if (name < 0 || !ids) return out;
    PatchResult failure = PatchResult::OK;
    int32_t counted_class = -1;  // method_ids are sorted by class, so one class is one run
    for (uint32_t i = 0; i < v.hdr->method_ids_size; i++) {
        if (ids[i].name_idx != static_cast<uint32_t>(name)) continue;
        const char* cls = v.type_descriptor(ids[i].class_idx);
        if (!cls || (target.class_descriptor && !same_or_relocated(target.class_descriptor, cls))) continue;
        char signature[SIGNATURE_MAX];
        const bool shape = v.signature(ids[i].proto_idx, signature, sizeof(signature)) &&
                           same_or_relocated(target.method_signature, signature);
        if (!shape && !target.class_descriptor) continue;  // some other method of that name, somewhere
        const ClassDef* cd = v.find_class_def(ids[i].class_idx);
        if (!cd) continue;  // referenced here, defined in another DEX

        // A method id is only a reference: the class may inherit the method instead of defining it.
        EncodedMethod found{};
        bool defined = false;
        const bool well_formed = for_each_method(v, *cd, [&](const EncodedMethod& m) {
            if (m.method_idx != i) return true;
            found = m;
            defined = true;
            return false;
        });
        if (!well_formed && failure == PatchResult::OK) failure = PatchResult::MALFORMED;
        if (!well_formed || !defined) continue;
        const bool has_code = found.code_off != 0 && !(found.access_flags & (ACC_NATIVE | ACC_ABSTRACT));
        if (!has_code && !target.class_descriptor) continue;  // an interface that declares it
        if (counted_class != ids[i].class_idx) {
            counted_class = ids[i].class_idx;
            out.classes++;
        }
        if (!shape) continue;
        out.methods++;
        const PatchResult r = !has_code ? PatchResult::NO_CODE
                              : write   ? patch_method(v, found, target, cls, signature)
                                        : PatchResult::OK;
        if (r != PatchResult::OK) {
            if (failure == PatchResult::OK) failure = r;
        } else if (write) {
            out.patched++;
        }
    }
    if (failure != PatchResult::OK) out.result = failure;
    else if (out.methods > 0) out.result = PatchResult::OK;
    else if (out.classes > 0) out.result = PatchResult::METHOD_ABSENT;
    return out;
}

}  // namespace ph::dex
