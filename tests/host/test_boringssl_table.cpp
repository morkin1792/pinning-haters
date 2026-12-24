// SPDX-License-Identifier: GPL-3.0-or-later
// Host-side test for the static-BoringSSL table locator: synthetic ADRP+ADD decoding, then (for
// every library given on the command line: libflutter.so builds, WebRTC, OpenTok, …) a file "load" — PT_LOADs copied to their vaddrs,
// R_AARCH64_RELATIVE applied — and a run of the real locator over it. The same loader serves the
// JNI registration table locators (tls/http_engine.cpp, tls/conscrypt_chain.cpp): made-up tables first,
// then real libraries.
#include <elf.h>
#include <fcntl.h>
#include <link.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <unistd.h>

#include "got/got_hook.h"
#include "log/log.h"
#include "tls/boringssl_table.h"
#include "tls/chain_swap.h"
#include "tls/conscrypt_chain.h"
#include "tls/http_engine.h"
#include "tls/mbedtls_static.h"
#include "tls/openssl_table.h"
#include "tls/peer_chain.h"
#include "tls/rust_roots.h"
#include "tls/rust_verifier.h"
#include "tls/tls_hooks.h"

using namespace ph;

// The module's sink is Android-only; the locator only logs.
namespace ph::log {
void write(ipc::LogLevel, const char*, ...) {}
void coverage(SurfaceId, const char*, ...) {}
}  // namespace ph::log
namespace ph::tls {
const RealChain* real_chain_for(const char*, uint16_t) { return nullptr; }  // tests/conscrypt has one

// The least a certificate needs to have a subject and a public key.
static std::string der(uint8_t tag, const std::string& content) {
    return std::string{static_cast<char>(tag), static_cast<char>(content.size())} + content;
}
static std::string small_ca(const char* name) {
    const std::string algorithm = der(0x30, der(0x06, "\x2b\x65\x70")), subject = der(0x30, der(0x31, der(0x0c, name)));
    return der(0x30, der(0x30, der(0xa0, der(0x02, "\x02")) + der(0x02, "\x01") + algorithm + subject + der(0x30, "") + subject +
                                   der(0x30, algorithm + der(0x03, "key"))));
}
const RealChain* interception_cas() {
    static const RealChain cas{{small_ca("first CA"), small_ca("second CA")}};
    return &cas;
}
}  // namespace ph::tls

static int checks = 0;
#define CHECK(cond)                                                          \
    do {                                                                     \
        checks++;                                                            \
        if (!(cond)) {                                                       \
            fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond); \
            return 1;                                                        \
        }                                                                    \
    } while (0)

static uint32_t adrp(uint32_t rd, int64_t page_delta) {
    const uint64_t imm = static_cast<uint64_t>(page_delta) & 0x1fffff;
    return 0x90000000u | static_cast<uint32_t>((imm & 3) << 29) | static_cast<uint32_t>(((imm >> 2) & 0x7ffff) << 5) | rd;
}
static uint32_t add_imm(uint32_t rd, uint32_t rn, uint32_t imm12) { return 0x91000000u | (imm12 << 10) | (rn << 5) | rd; }

static int synthetic() {
    const uintptr_t code_addr = 0x7000'0000'1000;
    const uintptr_t target = 0x7000'0012'3456;  // 0x122 pages ahead, low bits 0x456
    const int64_t delta = static_cast<int64_t>((target >> 12) - (code_addr >> 12));
    uint32_t code[8] = {0xd503201f, adrp(8, delta), 0xaa0803e9, add_imm(9, 8, 0x456), 0xd65f03c0, 0, 0, 0};
    uintptr_t ref = 0;
    CHECK(boringssl_table::find_adrp_add_ref(code, 8, code_addr, target, &ref));
    CHECK(ref == code_addr + 3 * 4);
    CHECK(!boringssl_table::find_adrp_add_ref(code, 8, code_addr, target + 1, &ref));   // wrong low bits
    CHECK(!boringssl_table::find_adrp_add_ref(code, 8, code_addr, target + 0x1000, &ref));  // wrong page
    uint32_t other_reg[4] = {adrp(8, delta), add_imm(9, 10, 0x456), 0, 0};
    CHECK(!boringssl_table::find_adrp_add_ref(other_reg, 4, code_addr, target, &ref));   // ADD from another register
    // Negative page delta.
    const uintptr_t low_target = code_addr - 0x5000 + 0x10;
    uint32_t back[2] = {adrp(1, -5), add_imm(1, 1, 0x10)};
    CHECK(boringssl_table::find_adrp_add_ref(back, 2, code_addr, low_target, &ref));
    return 0;
}

// HttpEngine's pin method and Conscrypt's certificate method among others in a made-up JNI registration table.
static int jni_tables() {
    alignas(16) static char strings[256];
    static uintptr_t table[12];
    static uint32_t code[16];
    const auto text = reinterpret_cast<uintptr_t>(strings), rows = reinterpret_cast<uintptr_t>(table),
               exec = reinterpret_cast<uintptr_t>(code);
    strcpy(strings, "MName");
    strcpy(strings + 16, "(JLjava/lang/String;)V");
    strcpy(strings + 64, "(JLjava/lang/String;[[BZJ)V");
    strcpy(strings + 128, "(JLjava/lang/Object;Ljava/lang/Object;ZJ)V");
    const ElfW(Half) count = 3;
    ElfW(Phdr) ph[count] = {};
    auto segment = [&](int i, uint32_t type, uint32_t flags, uintptr_t start, size_t size) {
        ph[i].p_type = type;
        ph[i].p_flags = flags;
        ph[i].p_vaddr = start;
        ph[i].p_filesz = ph[i].p_memsz = size;
    };
    segment(0, PT_LOAD, PF_R, text, sizeof(strings));
    segment(1, PT_LOAD, PF_R | PF_W, rows, sizeof(table));
    segment(2, PT_LOAD, PF_R | PF_X, exec, sizeof(code));
    got::Library lib{};
    lib.phdr = ph;
    lib.phnum = count;
    auto row = [&](int i, uintptr_t name, uintptr_t sig, uintptr_t fn) {
        table[i * 3] = name;
        table[i * 3 + 1] = sig;
        table[i * 3 + 2] = fn;
    };
    void** const third = reinterpret_cast<void**>(&table[8]);
    row(0, text, text + 16, exec);
    CHECK(http_engine::locate_add_pkp_slot(lib) == nullptr);
    row(2, text, text + 64, exec + 8);
    CHECK(http_engine::locate_add_pkp_slot(lib) == third);
    row(2, text, text + 128, exec + 8);
    CHECK(http_engine::locate_add_pkp_slot(lib) == third);
    row(2, text, text + 64, text);  // the code pointer is not code
    CHECK(http_engine::locate_add_pkp_slot(lib) == nullptr);
    row(2, 0, text + 64, exec + 8);  // no name
    CHECK(http_engine::locate_add_pkp_slot(lib) == nullptr);
    row(2, text, text + 64, exec + 8);
    row(3, text, text + 128, exec + 12);  // two candidates: never guess
    CHECK(http_engine::locate_add_pkp_slot(lib) == nullptr);
    // Conscrypt's row is told by its name and by the holder class in any package.
    strcpy(strings, "SSL_get0_peer_certificates");
    strcpy(strings + 64, "(JLa/b/org/conscrypt/NativeSsl;)[[B");
    row(3, text, text, exec);
    CHECK(conscrypt_chain::locate_slot(lib) == third);
    strcpy(strings + 64, "(JLa/b/org/conscrypt/NativeSsl;)[B");
    CHECK(conscrypt_chain::locate_slot(lib) == nullptr);
    CHECK(conscrypt_chain::install(lib) == PatternResult::ABSENT);
    strings[0] = 'T';  // another method with the same signature
    strcpy(strings + 64, "(JLa/b/org/conscrypt/NativeSsl;)[[B");
    CHECK(conscrypt_chain::locate_slot(lib) == nullptr);
    CHECK(conscrypt_chain::install(lib) == PatternResult::FAILED);
    return 0;
}

// CONSCRYPT: a BoringSSL that also registers Conscrypt's native methods.
// SHARED: OpenSSL's own libssl.so and libcrypto.so, or BoringSSL's libcrypto.so. No backend here may claim one.
enum class Expect { BORINGSSL, CONSCRYPT, OPENSSL, HTTP_ENGINE, SHARED, RUST, OLD_BORINGSSL };

// Loads an ELF file the way the dynamic linker would lay it out, enough for read-only scanning.
static int locate_in_file(const char* path, Expect expect) {
    const int fd = open(path, O_RDONLY);
    if (fd < 0) { perror(path); return 1; }
    struct stat st{};
    fstat(fd, &st);
    auto* file = static_cast<uint8_t*>(mmap(nullptr, st.st_size, PROT_READ, MAP_PRIVATE, fd, 0));
    close(fd);
    CHECK(file != MAP_FAILED);
    const auto* eh = reinterpret_cast<const ElfW(Ehdr)*>(file);
    CHECK(memcmp(eh->e_ident, ELFMAG, SELFMAG) == 0 && eh->e_machine == EM_AARCH64);
    const auto* ph = reinterpret_cast<const ElfW(Phdr)*>(file + eh->e_phoff);
    size_t span = 0;
    for (int i = 0; i < eh->e_phnum; i++)
        if (ph[i].p_type == PT_LOAD && ph[i].p_vaddr + ph[i].p_memsz > span) span = ph[i].p_vaddr + ph[i].p_memsz;
    auto* region = static_cast<uint8_t*>(mmap(nullptr, span, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0));
    CHECK(region != MAP_FAILED);
    const ElfW(Dyn)* dyn = nullptr;
    for (int i = 0; i < eh->e_phnum; i++) {
        if (ph[i].p_type == PT_LOAD) memcpy(region + ph[i].p_vaddr, file + ph[i].p_offset, ph[i].p_filesz);
        if (ph[i].p_type == PT_DYNAMIC) dyn = reinterpret_cast<const ElfW(Dyn)*>(region + ph[i].p_vaddr);
    }
    CHECK(dyn != nullptr);
    // R_AARCH64_RELATIVE from whichever encoding the library uses: plain RELA (Flutter), Android
    // packed APS2 (Chromium, large apps), RELR (newer NDK defaults).
    const ElfW(Rela)* rela = nullptr;
    size_t relasz = 0;
    const uint8_t* aps2 = nullptr;
    size_t aps2sz = 0;
    const uint64_t* relr = nullptr;
    size_t relrsz = 0;
    const ElfW(Sym)* syms = nullptr;
    for (; dyn->d_tag != DT_NULL; dyn++) {
        if (dyn->d_tag == DT_SYMTAB) syms = reinterpret_cast<const ElfW(Sym)*>(region + dyn->d_un.d_ptr);
        if (dyn->d_tag == DT_RELA) rela = reinterpret_cast<const ElfW(Rela)*>(region + dyn->d_un.d_ptr);
        if (dyn->d_tag == DT_RELASZ) relasz = dyn->d_un.d_val;
        if (dyn->d_tag == 0x60000011 /* DT_ANDROID_RELA */) aps2 = region + dyn->d_un.d_ptr;
        if (dyn->d_tag == 0x60000012 /* DT_ANDROID_RELASZ */) aps2sz = dyn->d_un.d_val;
        if (dyn->d_tag == 0x24 /* DT_RELR */ || dyn->d_tag == 0x6fffe000 /* DT_ANDROID_RELR */) relr = reinterpret_cast<const uint64_t*>(region + dyn->d_un.d_ptr);
        if (dyn->d_tag == 0x23 /* DT_RELRSZ */ || dyn->d_tag == 0x6fffe001 /* DT_ANDROID_RELRSZ */) relrsz = dyn->d_un.d_val;
    }
    const auto base = reinterpret_cast<uintptr_t>(region);
    size_t relative = 0;
    auto apply = [&](uint64_t offset, uint64_t info, int64_t addend) {
        const uint32_t type = ELF64_R_TYPE(info);
        if (type == R_AARCH64_RELATIVE) {
            *reinterpret_cast<uintptr_t*>(region + offset) = base + static_cast<uintptr_t>(addend);
            relative++;
        } else if ((type == R_AARCH64_ABS64 || type == R_AARCH64_GLOB_DAT) && syms) {
            // Symbol-based slots (OpenSSL's SSL_METHOD tables are filled this way): S + A for a
            // symbol this library defines, left zero for an undefined one.
            const ElfW(Sym)& sym = syms[ELF64_R_SYM(info)];
            if (sym.st_shndx != SHN_UNDEF && sym.st_value)
                *reinterpret_cast<uintptr_t*>(region + offset) = base + sym.st_value + static_cast<uintptr_t>(addend);
        }
    };
    for (size_t i = 0; rela && i < relasz / sizeof(ElfW(Rela)); i++) apply(rela[i].r_offset, rela[i].r_info, rela[i].r_addend);
    if (aps2 && aps2sz > 4 && memcmp(aps2, "APS2", 4) == 0) {
        const uint8_t* p = aps2 + 4;
        const uint8_t* const end = aps2 + aps2sz;
        auto sleb = [&]() -> int64_t {
            int64_t v = 0;
            unsigned shift = 0;
            uint8_t byte;
            do {
                byte = *p++;
                v |= static_cast<int64_t>(byte & 0x7f) << shift;
                shift += 7;
            } while ((byte & 0x80) && p < end);
            if (shift < 64 && (byte & 0x40)) v |= -(int64_t{1} << shift);
            return v;
        };
        const int64_t count = sleb();
        uint64_t offset = static_cast<uint64_t>(sleb());
        uint64_t info = 0;
        int64_t addend = 0;
        for (int64_t done = 0; done < count && p < end;) {
            const int64_t group_size = sleb();
            const int64_t flags = sleb();
            const bool by_info = flags & 1, by_delta = flags & 2, by_addend = flags & 4, has_addend = flags & 8;
            int64_t group_delta = 0;
            if (by_delta) group_delta = sleb();
            if (by_info) info = static_cast<uint64_t>(sleb());
            if (by_addend && has_addend) addend += sleb();
            else if (!has_addend) addend = 0;
            for (int64_t k = 0; k < group_size; k++, done++) {
                offset += by_delta ? static_cast<uint64_t>(group_delta) : static_cast<uint64_t>(sleb());
                if (!by_info) info = static_cast<uint64_t>(sleb());
                if (has_addend && !by_addend) addend += sleb();
                apply(offset, info, addend);
            }
        }
    }
    if (relr) {
        uint64_t where = 0;
        for (size_t i = 0; i < relrsz / 8; i++) {
            const uint64_t entry = relr[i];
            if ((entry & 1) == 0) {
                where = entry;
                *reinterpret_cast<uintptr_t*>(region + where) += base;
                relative++;
                where += 8;
            } else {
                for (unsigned bit = 1; bit < 64; bit++)
                    if (entry & (uint64_t{1} << bit)) {
                        *reinterpret_cast<uintptr_t*>(region + where + (bit - 1) * 8) += base;
                        relative++;
                    }
                where += 63 * 8;
            }
        }
    }
    CHECK(relative > 1000);

    got::Library lib{};
    lib.bias = reinterpret_cast<uintptr_t>(region);
    lib.phdr = ph;
    lib.phnum = eh->e_phnum;
    snprintf(lib.path, sizeof(lib.path), "%s", path);
    CHECK(mbedtls_static::install(lib) == PatternResult::ABSENT);
    if (expect == Expect::RUST) {
        // How many places in the relocated data point into the CA; each has its length next to it.
        const auto uses = [&](const std::string& ca) {
            const auto from = reinterpret_cast<uintptr_t>(ca.data());
            size_t n = 0;
            for (const uintptr_t* w = reinterpret_cast<uintptr_t*>(region); w + 1 < reinterpret_cast<uintptr_t*>(region + span / 8 * 8); w++)
                n += *w >= from && *w < from + ca.size() && w[1] <= ca.size();
            return n;
        };
        const auto& cas = tls::interception_cas()->ders;
        CHECK(rust_roots::install(lib) == PatternResult::APPLIED);
        const size_t each = uses(cas[0]);
        CHECK(each >= 1 && uses(cas[1]) == each);
        CHECK(rust_roots::install(lib) == PatternResult::APPLIED);  // the same places again, no more
        CHECK(uses(cas[0]) == each && uses(cas[1]) == each);
        // The verifiers' tables: three functions of each are replaced, and a second pass finds the same ones.
        const std::vector<rust_verifier::Table> tables = rust_verifier::locate(lib);
        std::vector<void*> before, after;
        const auto functions = [&](std::vector<void*>* out) {
            for (const rust_verifier::Table& t : tables) out->insert(out->end(), {*t.certificate, *t.signature[0], *t.signature[1]});
        };
        functions(&before);
        CHECK(!tables.empty() && rust_verifier::install(lib) == PatternResult::APPLIED);
        functions(&after);
        for (size_t i = 0; i < before.size(); i++) CHECK(before[i] != after[i]);
        CHECK(rust_verifier::locate(lib).size() == tables.size() && rust_verifier::install(lib) == PatternResult::APPLIED);
        std::vector<void*> again;
        functions(&again);
        CHECK(again == after);
        printf("%s: %zu pointers to each CA, %zu verifiers\n", path, each, tables.size());
        munmap(region, span);
        munmap(file, st.st_size);
        return 0;
    }
    CHECK(rust_roots::install(lib) == PatternResult::ABSENT);
    CHECK(rust_verifier::install(lib) == PatternResult::ABSENT);
    void** const pins = http_engine::locate_add_pkp_slot(lib);
    CHECK((pins != nullptr) == (expect == Expect::HTTP_ENGINE));
    if (pins) {
        printf("%s: addPkp code pointer at 0x%zx -> 0x%zx\n", path, reinterpret_cast<uintptr_t>(pins) - base,
               reinterpret_cast<uintptr_t>(*pins) - base);
        void* const before = *pins;
        const auto inside = [&](const char* folder) {
            snprintf(lib.path, sizeof(lib.path), "%s/%s", folder, got::basename_of(path));
        };
        // One function per place, and neither touches a library of the other's.
        inside("/data/app/some.app/lib/arm64");
        CHECK(http_engine::install(lib) == PatternResult::ABSENT && *pins == before);
        inside("/apex/com.android.tethering/lib64");
        CHECK(http_engine::install_app_cronet(lib) == PatternResult::ABSENT && *pins == before);
        CHECK(http_engine::install(lib) == PatternResult::APPLIED && *pins != before);
        inside("/data/app/some.app/lib/arm64");
        CHECK(http_engine::install_app_cronet(lib) == PatternResult::APPLIED && *pins != before);
        munmap(region, span);
        munmap(file, st.st_size);
        return 0;
    }
    void** const peer = conscrypt_chain::locate_slot(lib);
    CHECK((peer != nullptr) == (expect == Expect::CONSCRYPT));
    if (peer) {
        printf("%s: SSL_get0_peer_certificates code pointer at 0x%zx -> 0x%zx\n", path,
               reinterpret_cast<uintptr_t>(peer) - base, reinterpret_cast<uintptr_t>(*peer) - base);
        void* const before = *peer;
        CHECK(conscrypt_chain::install(lib) == PatternResult::APPLIED);
        void* const replaced = *peer;
        CHECK(replaced != before);
        CHECK(conscrypt_chain::install(lib) == PatternResult::APPLIED && *peer == replaced);  // a second look
    } else {
        CHECK(conscrypt_chain::install(lib) == PatternResult::ABSENT);
    }
    if (expect == Expect::SHARED) {
        CHECK(boringssl_table::install(lib) == PatternResult::ABSENT);
        CHECK(openssl_table::install(lib) == PatternResult::ABSENT);
        printf("%s: left to the import hooks\n", path);
        munmap(region, span);
        munmap(file, st.st_size);
        return 0;
    }
    bool has_strings = false;
    void** slot = boringssl_table::locate_session_verify_slot(lib, &has_strings);
    // The OpenSSL backend over the same file: a BoringSSL must read as "not OpenSSL", an OpenSSL
    // with exports must yield its SSL_METHOD ssl_connect slot.
    bool has_openssl = false;
    openssl_table::Exports ex;
    void** connect_slots[2] = {};
    const size_t connect_count = openssl_table::locate_connect_slots(lib, &has_openssl, &ex, connect_slots);
    void** connect_slot = connect_count ? connect_slots[0] : nullptr;
    if (expect == Expect::OPENSSL) {
        // An OpenSSL build: same purpose strings, no method table. The locator must say so, never guess.
        CHECK(has_strings);
        CHECK(slot == nullptr);
        CHECK(has_openssl);
        CHECK(openssl_table::is_openssl(lib));
        CHECK(boringssl_table::install(lib) == PatternResult::ABSENT);
        if (!connect_slot) {
            // Diagnostics for a locator miss: which exports resolved, what TLS_client_method starts with.
            printf("  exports: TLS_client_method=0x%zx SSL_set_verify=0x%zx SSL_get_verify_callback=0x%zx SSL_set_verify_result=0x%zx\n",
                   ex.tls_client_method ? ex.tls_client_method - lib.bias : 0, ex.set_verify ? ex.set_verify - lib.bias : 0,
                   ex.get_verify_callback ? ex.get_verify_callback - lib.bias : 0, ex.set_verify_result ? ex.set_verify_result - lib.bias : 0);
            if (ex.tls_client_method) {
                const auto* code = reinterpret_cast<const uint32_t*>(ex.tls_client_method);
                printf("  TLS_client_method code: %08x %08x %08x %08x\n", code[0], code[1], code[2], code[3]);
            }
        }
        CHECK(connect_slot != nullptr);
        if (connect_slot) {
            CHECK(ex.set_verify && ex.get_verify_callback && ex.set_verify_result);
            for (size_t k = 0; k < connect_count; k++) {
                const uintptr_t fn = reinterpret_cast<uintptr_t>(*connect_slots[k]) - lib.bias;
                CHECK(fn > 0x1000 && fn < span);
                // Every release connects through one function (ossl_statem_connect) in both tables.
                CHECK(*connect_slots[k] == *connect_slots[0]);
                printf("%s: OpenSSL %s table, ssl_connect slot at 0x%zx -> 0x%zx\n", path, k ? "TLS_method" : "client",
                       reinterpret_cast<uintptr_t>(connect_slots[k]) - lib.bias, fn);
            }
        }
        munmap(region, span);
        munmap(file, st.st_size);
        return 0;
    }
    CHECK(!has_openssl);
    CHECK(!openssl_table::is_openssl(lib));
    CHECK(connect_slot == nullptr);
    if (expect == Expect::OLD_BORINGSSL) {
        // From before the method table: nothing may be written, whatever pointer lies nearest.
        CHECK(has_strings && slot == nullptr);
        CHECK(boringssl_table::install(lib) == PatternResult::FAILED);
        printf("%s: BoringSSL without the method table, refused\n", path);
        munmap(region, span);
        munmap(file, st.st_size);
        return 0;
    }
    CHECK(slot != nullptr);
    const uintptr_t fn = reinterpret_cast<uintptr_t>(*slot) - lib.bias;
    const uintptr_t slot_off = reinterpret_cast<uintptr_t>(slot) - lib.bias;
    // SSL_X509_METHOD: session_verify_cert_chain is the 10th member in current BoringSSL; the slots
    // around it must all be function pointers.
    for (int k = -9; k <= 2; k++) {
        const uintptr_t v = reinterpret_cast<uintptr_t>(slot[k]) - lib.bias;
        CHECK(v > 0x1000 && v < span);
    }
    printf("%s: session_verify_cert_chain at 0x%zx, table slot at 0x%zx (member %d of ssl_crypto_x509_method if it starts at 0x%zx)\n",
           path, fn, slot_off, 9, slot_off - 9 * 8);
    munmap(region, span);
    munmap(file, st.st_size);
    return 0;
}

// real_chain's data-layout helpers: the SAN reader, the certs-slot anchor and the hand-built stack.
int chain_swap_checks() {
    using namespace chain_swap;
    char host[64];
    // The certificate reader behind tls/rust_roots.cpp: one well-formed certificate or nothing.
    const std::string& ca = tls::interception_cas()->ders[0];
    const auto* bytes = reinterpret_cast<const uint8_t*>(ca.data());
    Bytes subject, key;
    CHECK(subject_and_key({bytes, ca.size()}, &subject, &key));
    CHECK(std::string(reinterpret_cast<const char*>(subject.data) + 4, subject.len - 4) == "first CA");
    CHECK(key.len == 12 && key.data + key.len == bytes + ca.size());
    for (size_t n = 0; n < ca.size(); n++) CHECK(!subject_and_key({bytes, n}, nullptr, nullptr));
    CHECK(!is_name(key) && !is_public_key(subject) && !is_name({bytes, 0}) && !is_public_key({bytes, 0}));
    // subjectAltName extension: OID, OCTET STRING, GeneralNames { dNSName "example.com" }.
    const uint8_t san[] = {0x30, 0x16, 0x06, 0x03, 0x55, 0x1d, 0x11, 0x04, 0x0f, 0x30, 0x0d, 0x82, 0x0b,
                           'e',  'x',  'a',  'm',  'p',  'l',  'e',  '.',  'c',  'o',  'm'};
    CHECK(leaf_dns_name(san, sizeof(san), host, sizeof(host)) && strcmp(host, "example.com") == 0);
    // critical flag, an rfc822Name first, then a wildcard dNSName only: no host.
    const uint8_t san2[] = {0x06, 0x03, 0x55, 0x1d, 0x11, 0x01, 0x01, 0xff, 0x04, 0x0d, 0x30, 0x0b,
                            0x81, 0x02, 'a',  'b',  0x82, 0x05, '*',  '.',  'a',  '.',  'b'};
    CHECK(!leaf_dns_name(san2, sizeof(san2), host, sizeof(host)));
    // a wildcard, then an exact name: the exact one.
    const uint8_t san3[] = {0x06, 0x03, 0x55, 0x1d, 0x11, 0x04, 0x10, 0x30, 0x0e,
                            0x82, 0x05, '*',  '.',  'a',  '.',  'b',  0x82, 0x05, 'x',  '.',  'a',  '.',  'b'};
    CHECK(leaf_dns_name(san3, sizeof(san3), host, sizeof(host)) && strcmp(host, "x.a.b") == 0);
    CHECK(!leaf_dns_name(san, sizeof(san), host, 5));          // does not fit
    CHECK(!leaf_dns_name(san, sizeof(san) - 4, host, sizeof(host)));  // truncated: length runs past the end
    const uint8_t bad[] = {0x06, 0x03, 0x55, 0x1d, 0x11, 0x04, 0x06, 0x30, 0x04, 0x82, 0x02, 'a', '/'};
    CHECK(!leaf_dns_name(bad, sizeof(bad), host, sizeof(host)));  // not a host name
    const uint8_t none[] = {0x30, 0x03, 0x02, 0x01, 0x05};
    CHECK(!leaf_dns_name(none, sizeof(none), host, sizeof(host)));
    // Addresses. A dNSName, an IPv6 iPAddress, then two IPv4 ones: the first IPv4, and still the name.
    const uint8_t ip[] = {0x06, 0x03, 0x55, 0x1d, 0x11, 0x04, 0x23, 0x30, 0x21, 0x82, 0x01, 'a',
                          0x87, 0x10, 0,    0,    0,    0,    0,    0,    0,    0,    0,    0,    0, 0, 0, 0, 0, 1,
                          0x87, 0x04, 203,  0,    113,  7,    0x87, 0x04, 1,    2,    3,    4};
    CHECK(leaf_ipv4(ip, sizeof(ip), host, sizeof(host)) && strcmp(host, "203.0.113.7") == 0);
    CHECK(leaf_dns_name(ip, sizeof(ip), host, sizeof(host)) && strcmp(host, "a") == 0);
    // An address written as a dNSName, and a name that is no address.
    const uint8_t ip_dns[] = {0x06, 0x03, 0x55, 0x1d, 0x11, 0x04, 0x0b, 0x30, 0x09,
                              0x82, 0x07, '1',  '.',  '2',  '.',  '3',  '.',  '4'};
    CHECK(leaf_ipv4(ip_dns, sizeof(ip_dns), host, sizeof(host)) && strcmp(host, "1.2.3.4") == 0);
    CHECK(!leaf_ipv4(ip_dns, sizeof(ip_dns), host, 7));  // does not fit
    CHECK(!leaf_ipv4(ip_dns, sizeof(ip_dns) - 1, host, sizeof(host)));
    CHECK(!leaf_ipv4(san, sizeof(san), host, sizeof(host)) && !leaf_ipv4(none, sizeof(none), host, sizeof(host)));

    // A DER SEQUENCE of 100 bytes stands in for a certificate.
    std::string cert(100, '\x05');
    cert[0] = 0x30;
    cert[1] = 98;
    const std::vector<std::string> ders = {cert, cert};
    static void* stack;  // immortal by design; static so the leak checker sees it as reachable
    stack = make_buffer_stack(ders);
    CHECK(stack != nullptr);
    std::string leaf;
    CHECK(leaf_of(stack, &leaf) && leaf == cert);
    CHECK(!leaf_of(nullptr, &leaf));
    CHECK(!leaf_of(reinterpret_cast<void*>(uintptr_t{0x1000}), &leaf));  // unmapped: refused, not a crash
    uintptr_t junk[8] = {};
    CHECK(!leaf_of(junk, &leaf));  // num == 0

    // SSL_SESSION stand-in: `certs` sits in the word before the one holding the method table.
    static const int table = 0;
    auto* session = static_cast<uintptr_t*>(calloc(0x200 / sizeof(uintptr_t), sizeof(uintptr_t)));
    session[17] = reinterpret_cast<uintptr_t>(stack);
    session[18] = reinterpret_cast<uintptr_t>(&table);
    void** slot = find_certs_slot(session, &table);
    CHECK(slot == reinterpret_cast<void**>(&session[17]) && *slot == stack);
    session[18] = 0;
    CHECK(find_certs_slot(session, &table) == nullptr);
    free(session);
    CHECK(make_buffer_stack({}) == nullptr);
    return 0;
}

int main(int argc, char** argv) {
    if (synthetic()) return 1;
    if (chain_swap_checks()) return 1;
    if (jni_tables()) return 1;
    Expect expect = Expect::BORINGSSL;
    int libraries = 0;
    for (int i = 1; i < argc; i++) {
        if (strcmp(argv[i], "--absent") == 0) {
            expect = Expect::OPENSSL;
            continue;
        }
        if (strcmp(argv[i], "--old") == 0) {
            expect = Expect::OLD_BORINGSSL;
            continue;
        }
        if (strcmp(argv[i], "--http-engine") == 0) {
            expect = Expect::HTTP_ENGINE;
            continue;
        }
        if (strcmp(argv[i], "--shared") == 0) {
            expect = Expect::SHARED;
            continue;
        }
        if (strcmp(argv[i], "--conscrypt") == 0) {
            expect = Expect::CONSCRYPT;
            continue;
        }
        if (strcmp(argv[i], "--rust") == 0) {
            expect = Expect::RUST;
            continue;
        }
        libraries++;
        if (locate_in_file(argv[i], expect)) return 1;
    }
    printf("test_boringssl_table: %d checks passed (%d libraries)\n", checks, libraries);
    return 0;
}
