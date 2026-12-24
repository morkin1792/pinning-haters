// SPDX-License-Identifier: GPL-3.0-or-later
#include "go_tls.h"

#include <elf.h>
#include <link.h>
#include <pthread.h>
#include <string.h>

#include <algorithm>
#include <map>
#include <string>
#include <vector>

#include "../log/log.h"
#include "chain_swap.h"
#include "peer_chain.h"
#include "tls_hooks.h"

namespace ph::go_tls {

namespace {

using chain_swap::Bytes;
using chain_swap::safe_read;

enum class Job : uint8_t {
    CERTIFICATE_12,  // the message with the server's certificates, TLS 1.2
    CERTIFICATE_13,  // and TLS 1.3
    USE_PRESENTED,   // the proxy's signature is checked next
    USE_REAL,        // it was checked
};

struct Function {
    const char* name;  // behind the package's
    Job job;
    bool required;
};
constexpr Function kFunctions[] = {
    {"(*certificateMsg).unmarshal", Job::CERTIFICATE_12, true},
    {"(*certificateMsgTLS13).unmarshal", Job::CERTIFICATE_13, true},
    {"(*certificateVerifyMsg).unmarshal", Job::USE_PRESENTED, true},
    {"ecdheRSAKA", Job::USE_PRESENTED, true},
    {"ecdheECDSAKA", Job::USE_PRESENTED, true},
    {"rsaKA", Job::USE_PRESENTED, false},
    {"(*finishedMsg).unmarshal", Job::USE_REAL, true},
    {"(*newSessionTicketMsg).unmarshal", Job::USE_REAL, false},
};
constexpr size_t FUNCTIONS = std::size(kFunctions);
constexpr size_t MAX_HOOKS = 64;  // eight copies of crypto/tls; as many entries as ph_go_tls_stubs has

// ---- Where things are ------------------------------------------------------------------------

struct Range {
    uintptr_t from, to;
};

// The rest of the readable segment `at` lies in, 0 when it is outside the library.
size_t readable(const got::Library& lib, uintptr_t at) {
    for (uint16_t i = 0; i < lib.phnum; i++) {
        const ElfW(Phdr)& p = lib.phdr[i];
        const uintptr_t from = lib.bias + p.p_vaddr;
        if (p.p_type == PT_LOAD && (p.p_flags & PF_R) && at >= from && at < from + p.p_memsz) return from + p.p_memsz - at;
    }
    return 0;
}

// Go's table of functions (pclntab), written by the linker for stack traces. Only the first fields are
// used; they have been the same since 1.18, except that text_start is empty since 1.26.
struct FunctionTable {
    uint32_t magic;
    uint8_t zero[2];
    uint8_t instruction_size, pointer_size;
    uint64_t functions, files;
    uint64_t text_start;
    uint64_t names, compile_units, file_names, pc_data, entries;  // offsets from this header
};

struct Go {
    const FunctionTable* table;
    uintptr_t text;
};

// runtime.firstmoduledata: a pointer to the table, six slices over its parts, and the bounds of the
// code. In data the program may write to, so its size is what is looked through, not the library's.
bool find_go(const got::Library& lib, Go* go) {
    constexpr size_t SLICES = 6, MIN_PC = 1 + 3 * SLICES + 1, TEXT = MIN_PC + 2;
    for (uint16_t i = 0; i < lib.phnum; i++) {
        const ElfW(Phdr)& p = lib.phdr[i];
        if (p.p_type != PT_LOAD || !(p.p_flags & PF_W)) continue;
        const auto* w = reinterpret_cast<const uintptr_t*>((lib.bias + p.p_vaddr + 7) & ~uintptr_t{7});
        const auto* const end = reinterpret_cast<const uintptr_t*>(lib.bias + p.p_vaddr + p.p_filesz);
        for (; end - w > static_cast<ptrdiff_t>(TEXT); w++) {
            size_t full = 0;  // each slice as long as its capacity
            while (full < SLICES && w[2 + 3 * full] && w[2 + 3 * full] == w[3 + 3 * full]) full++;
            if (full < SLICES || w[0] % 8 || readable(lib, w[0]) < sizeof(FunctionTable)) continue;
            const auto* t = reinterpret_cast<const FunctionTable*>(w[0]);
            if ((t->magic != 0xfffffff0 && t->magic != 0xfffffff1) || t->pointer_size != 8 || w[1] != w[0] + t->names) continue;
            const uintptr_t entries = w[0] + t->entries;
            if (t->functions == 0 || readable(lib, entries) / 8 < t->functions) continue;
            if (w[MIN_PC] != w[TEXT] + *reinterpret_cast<const uint32_t*>(entries) || !readable(lib, w[TEXT])) continue;
            *go = {t, w[TEXT]};
            return true;
        }
    }
    return false;
}

using Addresses = uintptr_t[FUNCTIONS];

// Every package that has functions of these names: crypto/tls itself, and the copies of it (utls and
// others) that keep them.
std::map<std::string, Addresses> find_functions(const got::Library& lib, const Go& go) {
    std::map<std::string, Addresses> packages;
    const uintptr_t table = reinterpret_cast<uintptr_t>(go.table);
    const uintptr_t entries = table + go.table->entries, names = table + go.table->names;
    for (size_t i = 0; i < go.table->functions; i++) {
        const uint32_t* const entry = reinterpret_cast<const uint32_t*>(entries) + 2 * i;  // code offset, record offset
        const uintptr_t record = entries + entry[1];
        if (record % 4 || readable(lib, record) < 8) continue;
        const uintptr_t at = names + reinterpret_cast<const uint32_t*>(record)[1];
        const auto* name = reinterpret_cast<const char*>(at);
        const size_t len = strnlen(name, std::min<size_t>(readable(lib, at), 512));
        for (size_t f = 0; f < FUNCTIONS; f++) {
            const size_t tail = strlen(kFunctions[f].name);
            if (len < tail + 2 || memcmp(name + len - tail, kFunctions[f].name, tail) != 0 || name[len - tail - 1] != '.') continue;
            packages[std::string(name, len - tail - 1)][f] = go.text + entry[0];
            break;
        }
    }
    return packages;
}

// ---- What a handshake is shown ---------------------------------------------------------------

struct Slice {
    const void* data;
    size_t len, cap;
};

// One certificate of the proxy and what stands in for it. Never freed: Go keeps pointers into it.
struct Swap {
    std::string presented;
    const tls::RealChain* real;
    // The real chain, the presented certificate, the real leaf and the last of the real chain once more.
    // Go parses them into a list of the same order. Its garbage collector then keeps both leaves alive, so
    // either can be copied to the front without telling it. The end repeats the real chain because
    // some pins look at the last certificate.
    std::vector<Slice> certificates;
};

pthread_mutex_t g_lock = PTHREAD_MUTEX_INITIALIZER;
std::map<std::string, Swap>* g_swaps = nullptr;             // by the presented certificate
std::map<uintptr_t, const Swap*>* g_handshakes = nullptr;  // by goroutine, from certificate to finished

struct Hook {
    Job job;
    bool keeps_raw;  // CERTIFICATE_*: the message starts with a copy of its bytes (up to 1.22)
};
Hook g_hooks[MAX_HOOKS];
size_t g_hook_count = 0;

Slice slice_of(const std::string& der) { return {der.data(), der.size(), der.size()}; }

size_t u24(const uint8_t* p) { return size_t{p[0]} << 16 | size_t{p[1]} << 8 | p[2]; }

// The first certificate of a certificate message: type, length, in TLS 1.3 a context, length of the
// list, length of the certificate.
bool first_certificate(Job job, const uint8_t* p, size_t len, Bytes* out) {
    size_t at = 4;
    if (job == Job::CERTIFICATE_13) at += len > at ? 1 + size_t{p[at]} : 1;
    if (len < at + 6) return false;
    const size_t n = u24(p + at + 3);
    at += 6;
    if (n == 0 || n > len - at) return false;
    *out = {p + at, n};
    return true;
}

// The stand-in for a certificate message, or null to leave the message alone.
const Swap* swap_for(Job job, const uint8_t* message, size_t len) {
    Bytes leaf;
    char host[256];
    if (!first_certificate(job, message, len, &leaf)) return nullptr;
    if (!chain_swap::leaf_dns_name(leaf.data, leaf.len, host, sizeof(host)) &&
        !chain_swap::leaf_ipv4(leaf.data, leaf.len, host, sizeof(host)))
        return nullptr;
    // ponytail: port 443, as for the other linked-in stacks; the connection's own would have to be dug out
    // of Go's net package.
    const tls::RealChain* const real = tls::real_chain_for(host, 443);
    const std::string presented(reinterpret_cast<const char*>(leaf.data), leaf.len);
    if (!real || real->ders[0] == presented) return nullptr;  // nothing known, or no proxy in between
    pthread_mutex_lock(&g_lock);
    Swap& s = (*g_swaps)[presented];
    if (s.certificates.empty()) {
        s.presented = presented;
        s.real = real;
        for (const std::string& der : real->ders) s.certificates.push_back(slice_of(der));
        s.certificates.push_back(slice_of(s.presented));
        s.certificates.push_back(slice_of(real->ders.front()));
        s.certificates.push_back(slice_of(real->ders.back()));
    }
    pthread_mutex_unlock(&g_lock);
    return &s;
}

// Is this *x509.Certificate parsed from `der`? Its first field is a slice with the bytes.
bool is_certificate(uintptr_t object, const std::string& der) {
    Slice raw;
    std::string bytes(der.size(), '\0');
    return safe_read(reinterpret_cast<void*>(object), &raw, sizeof(raw)) && raw.len == der.size() &&
           safe_read(raw.data, bytes.data(), bytes.size()) && bytes == der;
}

// Is this the start of a tls.Conn, a client's, that is in its handshake? It starts with {net.Conn, isClient bool,
// handshakeFn}, since 1.21 a pointer for QUIC, {complete uint32, handshakeMutex {uint32, uint32}},
// handshakeErr error. handshakeFn is a method of the Conn itself, or of a type around it (utls), and the
// mutex is held for as long as the handshake runs. That tells it from what is left of a finished one,
// whose memory may already be somebody else's.
bool in_handshake(uintptr_t object, const uintptr_t* w) {
    uintptr_t closure[2], outer;
    const auto locked = [](uintptr_t word) { return static_cast<uint32_t>(word) == 0 && (word >> 32 & 1); };
    const size_t state = locked(w[4]) ? 4 : 5;
    return (w[2] & 0xff) == 1 && locked(w[state]) && !w[state + 2] && !w[state + 3] && w[3] % 8 == 0 &&
           safe_read(reinterpret_cast<void*>(w[3]), closure, sizeof(closure)) &&
           (closure[1] == object || (safe_read(reinterpret_cast<void*>(closure[1]), &outer, sizeof(outer)) && outer == object));
}

// Puts one of the two leaves first in the connection's list of certificates. The tls.Conn is on the
// goroutine's stack, as the receiver of the functions that run the handshake; its list is known by
// what is in it. `real` also ends the swap: the list gets the real chain's length.
bool choose(const Swap& swap, bool real, uintptr_t sp, uintptr_t stack_end) {
    constexpr size_t CONN = 64, MAX_STACK = 256 * 1024;  // words, bytes
    const size_t chain = swap.real->ders.size();
    if (stack_end <= sp) return false;
    uintptr_t last = 0;
    const auto* const end = reinterpret_cast<const uintptr_t*>(std::min(stack_end, sp + MAX_STACK));
    for (const auto* p = reinterpret_cast<const uintptr_t*>(sp); p < end; p++) {
        const uintptr_t object = *p;
        uintptr_t w[CONN], leaves[2];
        if (object == last || object % 8 || object < 0x10000 || object >> 48 || (object >= sp && object < stack_end)) continue;
        last = object;
        if (!safe_read(reinterpret_cast<void*>(object), w, sizeof(w)) || !in_handshake(object, w)) continue;
        for (size_t i = 8; i + 2 < CONN; i++) {
            if (w[i + 1] != chain + 3 || w[i + 2] < w[i + 1] || w[i] % 8) continue;
            auto* const list = reinterpret_cast<uintptr_t*>(w[i]);
            if (!safe_read(list + chain, leaves, sizeof(leaves)) || !is_certificate(leaves[0], swap.presented) ||
                !is_certificate(leaves[1], swap.real->ders[0]))
                continue;
            __atomic_store_n(list, leaves[real], __ATOMIC_RELEASE);
            if (real) __atomic_store_n(reinterpret_cast<uintptr_t*>(object) + i + 1, chain, __ATOMIC_RELEASE);
            return true;
        }
    }
    return false;
}

}  // namespace

// ---- Go's calls ------------------------------------------------------------------------------

extern "C" {

__attribute__((visibility("hidden"))) uintptr_t ph_go_tls_original[MAX_HOOKS];

// A Go call that arrived at entry `index`, on the stack of the thread. `args` are Go's first four
// argument registers, `sp` its stack pointer and `g` the goroutine. Returns the function to go on with, or
// 0: the call is done and args[0] is its result. Nothing in here may call into Go, and Go cannot stop this
// goroutine meanwhile.
__attribute__((used, visibility("hidden"))) uintptr_t ph_go_tls_call(uintptr_t* args, size_t index, uintptr_t sp,
                                                                      const uintptr_t* g) {
    const Hook& hook = g_hooks[index];
    const auto goroutine = reinterpret_cast<uintptr_t>(g);
    if (hook.job == Job::CERTIFICATE_12 || hook.job == Job::CERTIFICATE_13) {  // func (m *msg) unmarshal(data []byte) bool
        const Swap* const swap = swap_for(hook.job, reinterpret_cast<const uint8_t*>(args[1]), args[2]);
        pthread_mutex_lock(&g_lock);
        if (swap) (*g_handshakes)[goroutine] = swap;
        else g_handshakes->erase(goroutine);
        pthread_mutex_unlock(&g_lock);
        if (!swap) return ph_go_tls_original[index];
        // The message is new and empty. Its first fields are the bytes it was read from (Go hashes those, so
        // they stay the proxy's) and the certificates; the later releases have only the second.
        auto* message = reinterpret_cast<Slice*>(args[0]);
        if (hook.keeps_raw) *message++ = {reinterpret_cast<const void*>(args[1]), args[2], args[3]};
        *message = {swap->certificates.data(), swap->certificates.size(), swap->certificates.size()};
        args[0] = 1;
        return 0;
    }
    const bool real = hook.job == Job::USE_REAL;
    const Swap* swap = nullptr;
    pthread_mutex_lock(&g_lock);
    if (const auto it = g_handshakes->find(goroutine); it != g_handshakes->end()) {
        swap = it->second;
        if (real) g_handshakes->erase(it);
    }
    pthread_mutex_unlock(&g_lock);
    if (swap) {
        if (!choose(*swap, real, sp, g[1]))
            PH_LOGW("[go_tls] the connection's certificates were not found, the handshake will fail; surfaces.bundled_tls=false "
                    "leaves this app's Go alone");
        else if (real)
            PH_LOGD("[go_tls] connected; the app sees the real chain (%zu certificates)", swap->real->ders.size());
    }
    return ph_go_tls_original[index];
}

extern const char ph_go_tls_stubs[];
}

// Go calls through the swapped pointers with its own convention: arguments in x0 to x15, x28 the
// goroutine, x26 the closure, and nothing preserved but x28, x29 and the stack pointer. The goroutine's stack is
// a few KiB of heap, so the call moves to the thread's own stack, as Go does for its runtime
// (runtime.systemstack): g.m.g0.sched.sp. When that stack cannot be used, the original runs as if
// nothing were there. Offsets: g {stack.lo 0, stack.hi 8, m 48, sched.sp 56}, m {g0 0}.
__asm__(R"(
    .text
    .balign 16
    .hidden ph_go_tls_stubs
    .globl ph_go_tls_stubs
ph_go_tls_stubs:
    .rept 64
    hint #34            // bti c
    adr x16, .
    b ph_go_tls_enter
    nop
    .endr

ph_go_tls_enter:
    adr x17, ph_go_tls_stubs
    sub x16, x16, x17
    lsr x16, x16, #4                // the entry's number
    ldr x9, [x28, #48]              // this thread's m
    cbz x9, 1f
    ldr x10, [x9]                   // its g0
    cbz x10, 1f
    cmp x10, x28
    b.eq 1f
    ldr x11, [x10, #48]
    cmp x11, x9
    b.ne 1f
    ldp x12, x13, [x10]             // that stack's bounds
    ldr x14, [x10, #56]             // and its top
    cmp x14, x13
    b.hi 1f
    subs x15, x14, x12
    b.lo 1f
    cmp x15, #4, lsl #12            // room for 16 KiB?
    b.lo 1f
    and x14, x14, #-16
    mov x15, sp
    sub x14, x14, #64
    stp x0, x1, [x14]
    stp x2, x3, [x14, #16]
    stp x26, x30, [x14, #32]
    stp x29, x15, [x14, #48]
    mov sp, x14
    mov x0, x14
    mov x1, x16
    mov x2, x15
    mov x3, x28
    bl ph_go_tls_call
    mov x17, x0
    ldp x0, x1, [sp]
    ldp x2, x3, [sp, #16]
    ldp x26, x30, [sp, #32]
    ldp x29, x15, [sp, #48]
    mov sp, x15
    cbz x17, 2f
    br x17
1:
    adrp x17, ph_go_tls_original
    add x17, x17, :lo12:ph_go_tls_original
    ldr x17, [x17, x16, lsl #3]
    br x17
2:
    ret
)");

namespace {

uintptr_t stub(size_t i) { return reinterpret_cast<uintptr_t>(ph_go_tls_stubs) + 16 * i; }

// Go's type descriptors say how large the message is, and with that which fields it has.
bool layout_known(Job job, size_t size, bool* keeps_raw) {
    const size_t without = job == Job::CERTIFICATE_12 ? 24 : 128;
    *keeps_raw = size == without + 24;
    return size == without || *keeps_raw;
}

// Points every RELRO word that holds the function at an entry of ours. Returns how many there are,
// those of an earlier pass included.
size_t swap_pointers(const got::Library& lib, uintptr_t function, Job job) {
    size_t entry = 0, found = 0;
    while (entry < g_hook_count && ph_go_tls_original[entry] != function) entry++;
    for (uint16_t i = 0; i < lib.phnum; i++) {
        if (lib.phdr[i].p_type != PT_GNU_RELRO) continue;
        auto* w = reinterpret_cast<uintptr_t*>((lib.bias + lib.phdr[i].p_vaddr + 7) & ~uintptr_t{7});
        auto* const begin = w;
        auto* const end = reinterpret_cast<uintptr_t*>(lib.bias + lib.phdr[i].p_vaddr + lib.phdr[i].p_memsz);
        for (; w < end; w++) {
            if (entry < g_hook_count && *w == stub(entry)) found++;
            if (*w != function) continue;
            if (entry == g_hook_count) {
                Hook h{job, false};
                if (job == Job::CERTIFICATE_12 || job == Job::CERTIFICATE_13) {
                    // An interface table: interface, type, hash, marshal, unmarshal. The type is a pointer
                    // type, whose element is at 48; a type starts with its size.
                    uintptr_t element, size;
                    if (w - begin < 4 || !safe_read(reinterpret_cast<void*>(w[-3] + 48), &element, sizeof(element)) ||
                        !safe_read(reinterpret_cast<void*>(element), &size, sizeof(size)) || !layout_known(job, size, &h.keeps_raw))
                        continue;
                }
                if (entry == MAX_HOOKS) return 0;
                g_hooks[entry] = h;
                __atomic_store_n(&ph_go_tls_original[entry], function, __ATOMIC_RELEASE);
                g_hook_count++;
            }
            if (got::hook_slot(lib, reinterpret_cast<void**>(w), reinterpret_cast<void*>(stub(entry)))) found++;
        }
    }
    return found;
}

}  // namespace

PatternResult install(const got::Library& lib) {
    Go go;
    if (!find_go(lib, &go)) return PatternResult::ABSENT;
    PatternResult result = PatternResult::ABSENT;
    for (const auto& [package, addresses] : find_functions(lib, go)) {
        if (!addresses[0] && !addresses[1]) continue;  // a function that happens to have one of the names
        if (result == PatternResult::ABSENT) result = PatternResult::FAILED;
        if (!tls::interception_cas()) {
            PH_LOGW("[go_tls] %s has %s and the real chain is not available: real_chain is needed", got::basename_of(lib.path),
                    package.c_str());
            continue;
        }
        if (!g_swaps) {
            g_swaps = new std::map<std::string, Swap>;
            g_handshakes = new std::map<uintptr_t, const Swap*>;
        }
        // The certificates last: without the rest in place they would only break the handshake.
        const char* missing = nullptr;
        for (size_t f = FUNCTIONS; f-- > 0 && !missing;)
            if (!(addresses[f] && swap_pointers(lib, addresses[f], kFunctions[f].job)) && kFunctions[f].required)
                missing = kFunctions[f].name;
        if (missing) {
            PH_LOGW("[go_tls] %s: %s is not as expected at %s; left alone", got::basename_of(lib.path), package.c_str(), missing);
            continue;
        }
        PH_LOGI("[go_tls] %s: %s verifies the real chain", got::basename_of(lib.path), package.c_str());
        result = PatternResult::APPLIED;
    }
    return result;
}

}  // namespace ph::go_tls
