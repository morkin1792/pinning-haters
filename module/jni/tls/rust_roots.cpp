// SPDX-License-Identifier: GPL-3.0-or-later
#include "rust_roots.h"

#include <elf.h>
#include <link.h>

#include <string>
#include <vector>

#include "../log/log.h"
#include "chain_swap.h"
#include "peer_chain.h"
#include "tls_hooks.h"

namespace ph::rust_roots {

namespace {

using chain_swap::Bytes;

// One array entry, in words. Each part is a pointer followed by its length. An entry holds the whole
// certificate, or the subject and public key of it (both without their outer DER header) and an
// optional list of names the root is limited to, null when it is not limited. The remaining words are
// Rust's own tags; they differ between compiler versions and are neither read nor written.
struct Layout {
    size_t words;
    size_t certificate;  // NONE unless the entry is a whole certificate
    size_t subject;
    size_t key;
    size_t limits;
};
constexpr size_t NONE = SIZE_MAX;
constexpr Layout kLayouts[] = {
    {6, NONE, 0, 2, 4},        // webpki-roots up to 0.25
    {9, NONE, 1, 4, 7},        // webpki-roots 0.26 and later
    {3, 1, NONE, NONE, NONE},  // webpki-root-certs
};
constexpr size_t MIN_RUN = 16;  // the public list has over a hundred
constexpr size_t MAX_CAS = 4;

// The proxy's CAs as entries want them. Filled when the first list turns up and never freed: the app
// keeps pointers into it.
struct Anchor {
    Bytes certificate, subject, key;
};
const std::vector<Anchor>* g_anchors = nullptr;

const std::vector<Anchor>& anchors() {
    if (g_anchors) return *g_anchors;
    auto* const list = new std::vector<Anchor>;
    if (const tls::RealChain* cas = tls::interception_cas())  // immortal, so its bytes can be pointed at
        for (const std::string& der : cas->ders) {
            Anchor a{{reinterpret_cast<const uint8_t*>(der.data()), der.size()}, {}, {}};
            if (list->size() < MAX_CAS && chain_swap::subject_and_key(a.certificate, &a.subject, &a.key)) list->push_back(a);
        }
    g_anchors = list;
    return *list;
}

// The bytes a pointer and length pair at `w` describes, if they are inside the library.
bool part(const got::Library& lib, const uintptr_t* w, Bytes* out) {
    const uintptr_t start = w[0], len = w[1];
    if (len < 8 || len > 16384) return false;
    for (uint16_t i = 0; i < lib.phnum; i++) {
        const ElfW(Phdr)& p = lib.phdr[i];
        const uintptr_t from = lib.bias + p.p_vaddr, to = from + p.p_memsz;
        if (p.p_type != PT_LOAD || !(p.p_flags & PF_R) || start < from || start >= to || len > to - start) continue;
        *out = {reinterpret_cast<const uint8_t*>(start), len};
        return true;
    }
    return false;
}

bool is_entry(const got::Library& lib, const Layout& l, const uintptr_t* w) {
    if (g_anchors)  // one we changed on an earlier pass
        for (const Anchor& a : *g_anchors)
            if (l.certificate != NONE ? w[l.certificate] == reinterpret_cast<uintptr_t>(a.certificate.data)
                                      : w[l.subject] == reinterpret_cast<uintptr_t>(a.subject.data))
                return true;
    Bytes one, two;
    if (l.certificate != NONE) return part(lib, w + l.certificate, &one) && chain_swap::subject_and_key(one, nullptr, nullptr);
    return part(lib, w + l.subject, &one) && chain_swap::is_name(one) && part(lib, w + l.key, &two) && chain_swap::is_public_key(two);
}

// The length goes first: a new length with the old pointer still reads inside the library.
bool point(const got::Library& lib, uintptr_t* w, const Bytes& at) {
    return got::hook_slot(lib, reinterpret_cast<void**>(w + 1), reinterpret_cast<void*>(at.len)) &&
           got::hook_slot(lib, reinterpret_cast<void**>(w), const_cast<uint8_t*>(at.data));
}

// Gives up the last entries of the list, one per CA. The list is ordered by fingerprint, so which
// public roots these are is stable; they are small ones. The app misses them where it still meets the real
// certificates: off the proxy, and where rust_verifier shows it the real chain.
size_t replace(const got::Library& lib, const Layout& l, uintptr_t* first, size_t count) {
    size_t done = 0;
    for (size_t i = count; i-- > 0 && done < anchors().size();) {
        uintptr_t* const w = first + i * l.words;
        if (l.limits != NONE && w[l.limits]) continue;  // a root limited to some names stays limited
        const Anchor& a = anchors()[done];
        if (l.certificate != NONE ? !point(lib, w + l.certificate, a.certificate)
                                  : !point(lib, w + l.subject, a.subject) || !point(lib, w + l.key, a.key))
            break;
        done++;
    }
    return done;
}

}  // namespace

PatternResult install(const got::Library& lib) {
    size_t lists = 0, replaced = 0;
    for (uint16_t i = 0; i < lib.phnum; i++) {
        if (lib.phdr[i].p_type != PT_GNU_RELRO) continue;
        auto* w = reinterpret_cast<uintptr_t*>((lib.bias + lib.phdr[i].p_vaddr + 7) & ~uintptr_t{7});
        auto* const end = reinterpret_cast<uintptr_t*>(lib.bias + lib.phdr[i].p_vaddr + lib.phdr[i].p_memsz);
        while (w < end) {
            size_t skip = 1;
            for (const Layout& l : kLayouts) {
                size_t run = 0;
                while (static_cast<size_t>(end - w) >= (run + 1) * l.words && is_entry(lib, l, w + run * l.words)) run++;
                if (run < MIN_RUN) continue;
                lists++;
                replaced += replace(lib, l, w, run);
                skip = run * l.words;
                break;
            }
            w += skip;
        }
    }
    if (!lists) return PatternResult::ABSENT;
    if (replaced) {
        PH_LOGI("[rust_tls] the proxy's CA is in %zu built-in root list(s) of %s", lists, got::basename_of(lib.path));
        return PatternResult::APPLIED;
    }
    PH_LOGW("[rust_tls] %s trusts a built-in root list and the proxy's CA is not known: real_chain is needed", got::basename_of(lib.path));
    return PatternResult::FAILED;
}

}  // namespace ph::rust_roots
