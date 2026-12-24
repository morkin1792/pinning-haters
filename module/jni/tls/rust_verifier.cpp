// SPDX-License-Identifier: GPL-3.0-or-later
#include "rust_verifier.h"

#include <elf.h>
#include <link.h>
#include <pthread.h>
#include <sys/uio.h>
#include <unistd.h>

#include <algorithm>
#include <array>
#include <map>
#include <string>
#include <utility>

#include "../log/log.h"
#include "chain_swap.h"
#include "peer_chain.h"
#include "tls_hooks.h"

namespace ph::rust_verifier {

// Outside the unnamed namespace: in there GCC 15 gives it a private C++ name and the link fails.
extern "C" const char ph_rust_stubs[];

namespace {

using chain_swap::safe_read;

constexpr size_t MAX_STUBS = 128;  // as many entries as ph_rust_stubs has

struct Hook {
    uintptr_t original;
    bool signature;
};
Hook g_hooks[MAX_STUBS];
size_t g_hook_count = 0;

uintptr_t stub(size_t i) { return reinterpret_cast<uintptr_t>(ph_rust_stubs) + 16 * i; }

// What the code pointer in a slot was before an earlier pass changed it.
uintptr_t original_of(uintptr_t code) {
    for (size_t i = 0; i < g_hook_count; i++)
        if (code == stub(i)) return g_hooks[i].original;
    return code;
}

// ---- Finding the tables ----------------------------------------------------------------------

bool is_code(const got::Library& lib, uintptr_t at) {
    if (at % 4) return false;
    for (uint16_t i = 0; i < lib.phnum; i++) {
        const ElfW(Phdr)& p = lib.phdr[i];
        const uintptr_t from = lib.bias + p.p_vaddr;
        if (p.p_type == PT_LOAD && (p.p_flags & PF_X) && at >= from && at < from + p.p_filesz) return true;
    }
    return false;
}

// Does the function at `at` take a place for its result in x8, as one with a large result does? The code
// is read in a straight line, across jumps and into the shared pieces compilers cut out of functions:
// the first instruction that names x8 decides. `left` limits how many are read.
enum class X8 { INPUT, NOT_INPUT, UNTOUCHED };
X8 x8_at(const got::Library& lib, uintptr_t at, size_t* left, int depth = 0) {
    for (; *left; at += 4) {
        --*left;
        if (!is_code(lib, at)) break;
        const uint32_t w = *reinterpret_cast<const uint32_t*>(at);
        const uint32_t rd = w & 31, rn = w >> 5 & 31, rt2 = w >> 10 & 31, rm = w >> 16 & 31;
        if ((w & 0x7c000000) == 0x14000000) {  // b, bl
            const uintptr_t to = at + static_cast<uintptr_t>(static_cast<int64_t>(static_cast<int32_t>(w << 6) >> 4));
            if (!(w >> 31)) {
                at = to - 4;
                continue;
            }
            if (depth == 2) break;
            const X8 inside = x8_at(lib, to, left, depth + 1);
            if (inside != X8::UNTOUCHED) return inside;
            continue;
        }
        if ((w & 0xfffffc1f) == 0xd61f0000) return X8::INPUT;  // br: hands its arguments on (a verifier around another)
        if ((w & 0xfffffc1f) == 0xd63f0000) break;             // blr
        if ((w & 0xfffffc1f) == 0xd65f0000) return X8::UNTOUCHED;  // ret
        if ((w & 0x1c000000) == 0x14000000) continue;              // other branches, system
        if ((w & 0x0a000000) == 0x08000000) {                      // loads and stores
            const bool vector = w >> 26 & 1, pair = (w & 0x3a000000) == 0x28000000;
            const bool load = pair ? w >> 22 & 1 : (w >> 22 & 3) != 0;
            if ((w & 0x3b000000) == 0x18000000) {  // from a fixed place
                if (!vector && rd == 8) break;
                continue;
            }
            if (rn == 8) return X8::INPUT;
            if (!vector && (rd == 8 || (pair && rt2 == 8))) {
                if (load) break;
                return X8::INPUT;
            }
        } else if ((w & 0x1c000000) == 0x10000000) {  // with a constant
            const bool no_source = (w & 0x1f000000) == 0x10000000 || (w & 0x1f800000) == 0x12800000;
            if (!no_source && rn == 8) return X8::INPUT;
            if (rd == 8 && (w & 0x7f800000) != 0x72800000) break;
        } else if ((w & 0x0e000000) == 0x0a000000) {  // between registers
            if (rn == 8 || rm == 8) return X8::INPUT;
            if (rd == 8) break;
        }
    }
    return X8::NOT_INPUT;
}

}  // namespace

// Rust writes the table of a trait as {drop, size, alignment, functions in the order of the trait}. Up to
// 0.21 those are the certificate, two signatures, the list of schemes and one that returns a bool; since
// 0.22 Debug::fmt comes first and up to two more small ones follow. The first four return something large.
std::vector<Table> locate(const got::Library& lib) {
    std::vector<Table> tables;
    for (uint16_t i = 0; i < lib.phnum; i++) {
        if (lib.phdr[i].p_type != PT_GNU_RELRO) continue;
        auto* w = reinterpret_cast<uintptr_t*>((lib.bias + lib.phdr[i].p_vaddr + 7) & ~uintptr_t{7});
        auto* const end = reinterpret_cast<uintptr_t*>(lib.bias + lib.phdr[i].p_vaddr + lib.phdr[i].p_memsz);
        for (; end - w > 7; w++) {
            const uintptr_t size = w[1], alignment = w[2];
            if (size >= 0x10000 || alignment == 0 || alignment > 16 || (alignment & (alignment - 1)) || size % alignment ||
                (w[0] && !is_code(lib, w[0])))
                continue;
            uintptr_t f[9];
            size_t n = 0;  // functions, and perhaps the first word of the next table
            while (n < std::size(f) && w + 3 + n < end && is_code(lib, f[n] = original_of(w[3 + n]))) n++;
            const auto large = [&](size_t k) {
                size_t left = 96;
                return x8_at(lib, f[k], &left) == X8::INPUT;
            };
            const auto matches = [&](size_t first, size_t most) {
                return n >= first + 4 && n <= most && large(first) && large(first + 1) && large(first + 2) && large(first + 3);
            };
            size_t first;
            if (n >= 5 && matches(0, 6) && !large(4)) first = 0;
            else if (matches(1, 8) && !large(0)) first = 1;
            else continue;
            void** const slots = reinterpret_cast<void**>(w + 3 + first);
            tables.push_back({slots, {slots + 1, slots + 2}});
        }
    }
    return tables;
}

namespace {

// ---- What a verifier is shown ----------------------------------------------------------------

// A certificate as rustls keeps it: a Vec<u8>, or since 0.22 a borrowed slice with a tag in the place of
// the capacity. Three words in an order the compiler picks. With a capacity of 0 Rust takes the bytes for
// somebody else's and does not free them.
using Certificate = std::array<uintptr_t, 3>;

struct Order {
    uint8_t data, len;
    bool operator<(const Order& o) const { return std::pair(data, len) < std::pair(o.data, o.len); }
};

// Reads a certificate object. The length has been the last word in every compiler so far, so of two
// words that fit (the capacity is often the same number) the last one is taken.
bool read(const Certificate& c, Order* order, std::string* der) {
    for (uint8_t data = 0; data < 3; data++)
        for (uint8_t len = 3; len-- > 0;) {
            uint8_t head[2];
            if (len == data || c[len] < 64 || c[len] > 65536 || c[data] < 0x10000 ||
                !safe_read(reinterpret_cast<void*>(c[data]), head, sizeof(head)) || head[0] != 0x30 || !(head[1] & 0x80))
                continue;
            der->resize(c[len]);
            if (!safe_read(reinterpret_cast<void*>(c[data]), der->data(), der->size()) ||
                !chain_swap::subject_and_key({reinterpret_cast<const uint8_t*>(der->data()), der->size()}, nullptr, nullptr))
                continue;
            *order = {data, len};
            return true;
        }
    return false;
}

pthread_mutex_t g_lock = PTHREAD_MUTEX_INITIALIZER;
// The real chains as the app's compiler lays them out. Never freed: the app keeps pointers into them.
std::map<std::pair<const tls::RealChain*, Order>, std::vector<Certificate>>* g_chains = nullptr;
// The proxy's certificate of every handshake whose signature is still to be checked, by the place its
// object had in the connection's list.
std::map<uintptr_t, const Certificate*>* g_presented = nullptr;

const std::vector<Certificate>& laid_out(const tls::RealChain* real, Order order) {
    std::vector<Certificate>& list = (*g_chains)[{real, order}];
    if (list.empty())
        for (const std::string& der : real->ders) {
            Certificate c{};
            c[order.data] = reinterpret_cast<uintptr_t>(der.data());
            c[order.len] = der.size();
            list.push_back(c);
        }
    return list;
}

const Certificate* take_presented(uintptr_t place) {
    pthread_mutex_lock(&g_lock);
    const Certificate* c = nullptr;
    if (const auto it = g_presented->find(place); it != g_presented->end()) {
        c = it->second;
        g_presented->erase(it);
    }
    pthread_mutex_unlock(&g_lock);
    return c;
}

// fn verify_server_cert(&self, end_entity: &Certificate, intermediates: &[Certificate], …): x1, x2 and x3.
void show_real_chain(uintptr_t* x) {
    constexpr size_t MAX_CERTIFICATES = 32;
    // rustls splits one list into the two, so the second starts where the first ends. Almost every call of a
    // table that is something else ends here.
    const uintptr_t place = x[1], others = x[3];
    if (x[2] != place + sizeof(Certificate) || place % 8 || others >= MAX_CERTIFICATES) return;
    Certificate c;
    Order order;
    std::string presented;
    if (!safe_read(reinterpret_cast<void*>(place), c.data(), sizeof(c)) || !read(c, &order, &presented)) return;
    take_presented(place);  // of a connection that ended in between
    const auto* der = reinterpret_cast<const uint8_t*>(presented.data());
    char host[256];
    if (!chain_swap::leaf_dns_name(der, presented.size(), host, sizeof(host)) &&
        !chain_swap::leaf_ipv4(der, presented.size(), host, sizeof(host)))
        return;
    // ponytail: port 443, as for the other linked-in stacks; rustls does not know the socket.
    const tls::RealChain* const real = tls::real_chain_for(host, 443);
    if (!real || real->ders[0] == presented) return;  // nothing known, no proxy, or a verifier inside another

    pthread_mutex_lock(&g_lock);
    const std::vector<Certificate>& chain = laid_out(real, order);
    // The connection's own list gets the real certificates as well. What they replace is not freed (only
    // the app's allocator could): a few KB per connection through the proxy.
    std::vector<Certificate> list(others + 1);
    for (size_t i = 0; i < list.size(); i++) list[i] = chain[std::min(i, chain.size() - 1)];
    const size_t bytes = list.size() * sizeof(Certificate);
    const iovec from{list.data(), bytes}, to{reinterpret_cast<void*>(place), bytes};
    const bool written = process_vm_writev(getpid(), &from, 1, &to, 1, 0) == static_cast<ssize_t>(bytes);
    if (written) (*g_presented)[place] = new Certificate(c);
    pthread_mutex_unlock(&g_lock);
    x[1] = reinterpret_cast<uintptr_t>(chain.data());
    x[2] = reinterpret_cast<uintptr_t>(chain.data() + 1);
    x[3] = chain.size() - 1;
    PH_LOGD("[rust_tls] %s: the verifier is shown the real chain (%zu certificates)", host, chain.size());
}

}  // namespace

extern "C" {

// A call that arrived at entry `index`; `x` are the registers x0 to x8. Returns the function to go on with.
__attribute__((used, visibility("hidden"))) uintptr_t ph_rust_call(uintptr_t* x, size_t index) {
    const Hook& hook = g_hooks[index];
    if (!hook.signature) show_real_chain(x);
    // fn verify_tls1x_signature(&self, message: &[u8], cert: &Certificate, …): x3.
    else if (const Certificate* presented = take_presented(x[3])) x[3] = reinterpret_cast<uintptr_t>(presented);
    return hook.original;
}
}

// Everything the caller passed goes on to the original, which returns to the caller itself. The vector
// registers are kept for the functions that turn out to be something else.
#ifdef __aarch64__
__asm__(R"(
    .text
    .balign 16
    .hidden ph_rust_stubs
    .globl ph_rust_stubs
ph_rust_stubs:
    .rept 128
    hint #34            // bti c
    adr x16, .
    b ph_rust_enter
    nop
    .endr

ph_rust_enter:
    stp x29, x30, [sp, #-224]!
    mov x29, sp
    stp x0, x1, [sp, #16]
    stp x2, x3, [sp, #32]
    stp x4, x5, [sp, #48]
    stp x6, x7, [sp, #64]
    str x8, [sp, #80]
    stp q0, q1, [sp, #96]
    stp q2, q3, [sp, #128]
    stp q4, q5, [sp, #160]
    stp q6, q7, [sp, #192]
    adr x17, ph_rust_stubs
    sub x1, x16, x17
    lsr x1, x1, #4                  // the entry's number
    add x0, sp, #16
    bl ph_rust_call
    mov x16, x0
    ldp q6, q7, [sp, #192]
    ldp q4, q5, [sp, #160]
    ldp q2, q3, [sp, #128]
    ldp q0, q1, [sp, #96]
    ldr x8, [sp, #80]
    ldp x6, x7, [sp, #64]
    ldp x4, x5, [sp, #48]
    ldp x2, x3, [sp, #32]
    ldp x0, x1, [sp, #16]
    ldp x29, x30, [sp], #224
    br x16
)");
#else
extern "C" const char ph_rust_stubs[16 * MAX_STUBS] = {};  // the host tests only look for the tables
#endif

namespace {

bool redirect(const got::Library& lib, void** slot, bool signature) {
    const auto now = reinterpret_cast<uintptr_t>(*slot), original = original_of(now);
    if (original != now) return true;
    size_t i = 0;
    while (i < g_hook_count && (g_hooks[i].original != original || g_hooks[i].signature != signature)) i++;
    if (i == MAX_STUBS) return false;
    if (i == g_hook_count) {
        g_hooks[i] = {original, signature};
        g_hook_count++;
    }
    return got::hook_slot(lib, slot, reinterpret_cast<void*>(stub(i))) != nullptr;
}

}  // namespace

PatternResult install(const got::Library& lib) {
    const std::vector<Table> tables = locate(lib);
    // The start of an error text of rustls since 0.20.
    if (tables.empty() || !got::segments_contain(lib, "received corrupt message")) return PatternResult::ABSENT;
    if (!tls::interception_cas()) {
        PH_LOGW("[rust_tls] %s verifies with rustls and the real chain is not available: real_chain is needed", got::basename_of(lib.path));
        return PatternResult::FAILED;
    }
    if (!g_chains) {
        g_chains = new std::map<std::pair<const tls::RealChain*, Order>, std::vector<Certificate>>;
        g_presented = new std::map<uintptr_t, const Certificate*>;
    }
    size_t done = 0;
    for (const Table& t : tables)  // the signatures first: without them the certificate's swap would break the handshake
        done += redirect(lib, t.signature[0], true) && redirect(lib, t.signature[1], true) && redirect(lib, t.certificate, false);
    PH_LOGI("[rust_tls] %s: %zu of %zu possible rustls verifiers are shown the real chain", got::basename_of(lib.path), done, tables.size());
    return done == tables.size() ? PatternResult::APPLIED : PatternResult::FAILED;
}

}  // namespace ph::rust_verifier
