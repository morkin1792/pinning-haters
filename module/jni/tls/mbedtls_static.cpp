// SPDX-License-Identifier: GPL-3.0-or-later
#include "mbedtls_static.h"

#include <elf.h>
#include <link.h>
#include <string.h>
#include <sys/uio.h>
#include <unistd.h>

#include <array>
#include <iterator>
#include <utility>

#include "../log/log.h"
#include "chain_swap.h"
#include "tls_hooks.h"

namespace ph::mbedtls_static {

namespace {

using chain_swap::safe_read;

bool in_segment(const got::Library& lib, uintptr_t at, uint32_t flag, size_t len = 1) {
    for (uint16_t i = 0; i < lib.phnum; i++) {
        const ElfW(Phdr)& p = lib.phdr[i];
        const uintptr_t from = lib.bias + p.p_vaddr;
        if (p.p_type == PT_LOAD && (p.p_flags & flag) && at >= from && at + len <= from + p.p_filesz) return true;
    }
    return false;
}

// Code of any library: the functions that send and receive are the app's.
bool is_code(uintptr_t at) {
    if (at < 0x10000) return false;
    struct Search {
        uintptr_t at;
        bool found;
    } search{at, false};
    got::for_each_library(
        [](const got::Library& lib, void* ctx) {
            auto* const s = static_cast<Search*>(ctx);
            return s->found = in_segment(lib, s->at, PF_X);
        },
        &search);
    return search.found;
}
bool is_code_or_null(uintptr_t at) { return !at || is_code(at); }

bool names(const got::Library& lib, uintptr_t at, const char* name) {
    const size_t len = strlen(name) + 1;
    return in_segment(lib, at, PF_R, len) && !memcmp(reinterpret_cast<void*>(at), name, len);
}

// Calls visit(words, count) for every aligned address of the library's RELRO that could start a table, until
// it returns true.
template <typename F>
void each_table(const got::Library& lib, F&& visit) {
    for (uint16_t i = 0; i < lib.phnum; i++) {
        if (lib.phdr[i].p_type != PT_GNU_RELRO) continue;
        auto* w = reinterpret_cast<uintptr_t*>((lib.bias + lib.phdr[i].p_vaddr + 7) & ~uintptr_t{7});
        auto* const end = reinterpret_cast<uintptr_t*>(lib.bias + lib.phdr[i].p_vaddr + lib.phdr[i].p_memsz);
        for (; end - w > 8; w++)
            if (w[0] && w[0] < 16 && visit(w, static_cast<size_t>(end - w))) return;  // the kind of key, a small enum
    }
}

// ---- When a key is allocated -----------------------------------------------------------------

constexpr size_t MAX_HOOKS = 32;  // eight libraries
void* (*g_original[MAX_HOOKS])();
size_t g_hook_count = 0;

void set(void** slot, const void* value) {
    void* now;
    if (!slot || !safe_read(slot, &now, sizeof(now)) || now == value) return;
    // Fails rather than faults if this is not a place to write to.
    const iovec from{&value, sizeof(value)}, to{slot, sizeof(value)};
    if (process_vm_writev(getpid(), &from, 1, &to, 1, 0) == sizeof(value))
        PH_LOGD("[bundled_tls] linked-in mbedTLS → certificate problems ignored");
}

// Its frame starts below everything the caller saved, so the registers are part of what it reads.
__attribute__((noinline)) void visit_connections() {
    constexpr size_t STEP = 512, STEPS = 8;  // 1 KB is what lies in between in the builds measured
    const auto* at = static_cast<const char*>(__builtin_frame_address(0));
    uintptr_t words[STEP / sizeof(uintptr_t)], last = 0;
    for (size_t step = 0; step < STEPS && safe_read(at, words, STEP); step++, at += STEP)
        for (const uintptr_t w : words) {
            if (w == last || w < 0x10000 || w % 8) continue;
            const VerifySlots slots = verify_slots(last = w);
            set(slots.connection, reinterpret_cast<void*>(&tls::mbedtls_no_problem));
            set(slots.config, reinterpret_cast<void*>(&tls::mbedtls_no_problem));
        }
}

template <size_t I>
void* allocate_key() {
    __builtin_unwind_init();  // every register a caller may keep the connection in goes to the stack
    visit_connections();
    return g_original[I]();
}
template <size_t... I>
constexpr std::array<void* (*)(), sizeof...(I)> hooks(std::index_sequence<I...>) {
    return {&allocate_key<I>...};
}
constexpr auto kHooks = hooks(std::make_index_sequence<MAX_HOOKS>());

}  // namespace

// {kind, name, get_bitlen, can_do, verify, sign, [verify_rs, sign_rs], decrypt, encrypt, check_pair, ctx_alloc,
// ctx_free, …}. The bracketed two depend on the build. A key for ECDH alone can neither sign nor decrypt, so
// its table shows with a run of nulls where check_pair is, and the tables of one build are all alike.
size_t locate(const got::Library& lib, void*** out, size_t max) {
    if (!got::segments_contain(lib, "EC_DH")) return 0;
    size_t alloc = 0;
    each_table(lib, [&](const uintptr_t* w, size_t count) {
        if (!names(lib, w[1], "EC_DH")) return false;
        size_t i = 4;
        while (i < count && !w[i]) i++;
        if (i - 4 >= 4 && i - 4 <= 6 && i + 2 < count && in_segment(lib, w[i + 1], PF_X) && in_segment(lib, w[i + 2], PF_X))
            alloc = i + 1;
        return alloc != 0;
    });
    size_t n = 0;
    if (alloc)
        each_table(lib, [&](uintptr_t* w, size_t count) {
            bool named = false;
            for (const char* name : {"RSA", "EC", "EC_DH", "ECDSA"}) named = named || names(lib, w[1], name);
            void** const slot = reinterpret_cast<void**>(w + alloc);
            if (named && alloc < count && (in_segment(lib, w[alloc], PF_X) || got::is_hooked(slot))) out[n++] = slot;
            return n == max;
        });
    return n;
}

VerifySlots verify_slots(uintptr_t candidate) {
    // {conf, state and up to six more integers, [f_vrfy, p_vrfy,] f_send, f_recv, f_recv_timeout, …}
    // A client that reads the server's certificate, in every release; up to 2.7 it is one step further when it
    // parses it. A server that reads a client's is at 7 or 8, and is left alone.
    constexpr uint32_t SERVER_CERTIFICATE = 3, SERVER_KEY_EXCHANGE = 4;
    uintptr_t w[12], conf[24];
    if (!safe_read(reinterpret_cast<void*>(candidate), w, sizeof(w))) return {};
    const auto state = static_cast<uint32_t>(w[1]);
    if (state != SERVER_CERTIFICATE && state != SERVER_KEY_EXCHANGE) return {};
    if (w[0] % 8 || !safe_read(reinterpret_cast<void*>(w[0]), conf, sizeof(conf))) return {};
    // The last place that fits: {f_vrfy, p_vrfy, f_send} can look the same as {f_send, f_recv, f_recv_timeout}.
    size_t send = 8;
    while (send > 2 && !(is_code(w[send]) && is_code_or_null(w[send + 1]) && is_code_or_null(w[send + 2]) &&
                         (w[send + 1] || w[send + 2]) && !is_code(w[send + 3])))
        send--;
    if (send == 2) return {};
    VerifySlots slots{};
    // Without the callback the two words are integers, among them the TLS version, which is never 0.
    if (is_code_or_null(w[send - 2])) slots.connection = reinterpret_cast<void**>(candidate) + send - 2;
    // {…, f_dbg, p_dbg, f_rng, p_rng, f_get_cache, f_set_cache, p_cache, f_sni, p_sni, f_vrfy, …}
    for (size_t i = 0; i + 9 < std::size(conf); i++)
        if (is_code(conf[i + 2]) && is_code_or_null(conf[i]) && is_code_or_null(conf[i + 4]) &&
            is_code_or_null(conf[i + 5]) && is_code_or_null(conf[i + 7]) && is_code_or_null(conf[i + 9])) {
            slots.config = reinterpret_cast<void**>(w[0]) + i + 9;
            break;
        }
    return slots;
}

PatternResult install(const got::Library& lib) {
    void** slots[8];
    const size_t n = locate(lib, slots, std::size(slots));
    if (!n) return PatternResult::ABSENT;
    for (size_t k = 0; k < n; k++) {
        if (got::is_hooked(slots[k])) continue;
        const auto original = reinterpret_cast<void* (*)()>(*slots[k]);
        size_t i = 0;
        while (i < g_hook_count && g_original[i] != original) i++;
        if (i == MAX_HOOKS) return PatternResult::FAILED;
        if (i == g_hook_count) g_original[g_hook_count++] = original;
        if (!got::hook_slot(lib, slots[k], reinterpret_cast<void*>(kHooks[i]))) return PatternResult::FAILED;
    }
    return PatternResult::APPLIED;
}

}  // namespace ph::mbedtls_static
