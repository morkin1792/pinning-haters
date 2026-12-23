// SPDX-License-Identifier: GPL-3.0-or-later
// patch_csharp_tls over a made-up runtime, patch_unity_tables over a made-up libunity, and
// interface_static: decoding where il2cpp_unity_install_unitytls_interface stores libunity's UnityTls
// table. The instruction words are the ones of Unity 6000.7's libil2cpp (arm64); the decoder never
// executes them, so the host architecture does not matter.
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>

#include "tls/unity_il2cpp.h"
#include "log/log.h"

namespace ph::log {
void write(ipc::LogLevel, const char*, ...) {}
void coverage(SurfaceId, const char*, ...) {}
}  // namespace ph::log

static int checks = 0;
#define CHECK(cond)                                                          \
    do {                                                                     \
        checks++;                                                            \
        if (!(cond)) {                                                       \
            fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond); \
            return 1;                                                        \
        }                                                                    \
    } while (0)

// A made-up runtime for patch_csharp_tls: a class is its name, parent, interfaces and methods; a
// method starts with its code pointer, like the real MethodInfo.
namespace fake {
struct Method {
    void* words[11];
    const char* name;
    uint32_t params;
};
struct Class {
    const char* name;
    Class* parent;
    Class* iface;
    Method* method;
};
int refusals = 0;
void refuse(void*, void*, const void*) { refusals++; }  // "throws": invoke() below reports it
void remember(void* self, void*, const void*) { *static_cast<int*>(self) = 1; }
void other(void*, void*, const void*) {}
void invoker() {}

#define CODE(f) reinterpret_cast<void*>(&f)
Class iface{"TlsAuthentication", nullptr, nullptr, nullptr};
Method m_refuse{{CODE(refuse), CODE(refuse)}, "NotifyServerCertificate", 1};
Method m_abstract{{nullptr, CODE(invoker)}, "NotifyServerCertificate", 1};
Method m_child{{CODE(remember), CODE(invoker)}, "Moved.Org.BouncyCastle.Tls.TlsAuthentication.NotifyServerCertificate", 1};
Method m_two{{CODE(other), CODE(other)}, "NotifyServerCertificate", 2};
Method m_stranger{{CODE(other), CODE(other)}, "NotifyServerCertificate", 1};
Class pinned{"PinnedAuthentication", nullptr, &iface, &m_refuse};
Class base{"ServerOnlyTlsAuthentication", nullptr, &iface, &m_abstract};
Class child{"a", &base, nullptr, &m_child};  // inherits the interface
Class overload{"Overload", nullptr, &iface, &m_two};
Class stranger{"Stranger", nullptr, nullptr, &m_stranger};  // same method name, unrelated class
Class* classes[] = {&stranger, &pinned, &child, &base, &overload, &iface};
size_t visible = 6;
void* assemblies[] = {classes};

ph::unity_il2cpp::Reflection api() {
    ph::unity_il2cpp::Reflection r{};
    r.domain_get_assemblies = [](const void*, size_t* n) { *n = 1; return assemblies; };
    r.assembly_get_image = [](const void* a) { return const_cast<void*>(a); };
    r.image_get_class_count = [](const void*) { return visible; };
    r.image_get_class = [](const void*, size_t i) -> void* { return classes[i]; };
    r.class_get_name = [](void* k) { return static_cast<Class*>(k)->name; };
    r.class_get_parent = [](void* k) -> void* { return static_cast<Class*>(k)->parent; };
    r.class_get_interfaces = [](void* k, void** it) -> void* { return *it ? nullptr : (*it = k, static_cast<Class*>(k)->iface); };
    r.class_get_methods = [](void* k, void** it) -> void* { return *it ? nullptr : (*it = k, static_cast<Class*>(k)->method); };
    r.method_get_name = [](const void* m) { return static_cast<const Method*>(m)->name; };
    r.method_get_param_count = [](const void* m) { return static_cast<const Method*>(m)->params; };
    r.runtime_invoke = [](const void* m, void* self, void** params, void** exc) -> void* {
        void* code = *static_cast<void* const*>(m);
        reinterpret_cast<void (*)(void*, void*, const void*)>(code)(self, params[0], m);
        if (code == CODE(refuse)) *exc = self;
        return nullptr;
    };
    return r;
}
void call(Method& m, void* self) { reinterpret_cast<void (*)(void*, void*, const void*)>(m.words[0])(self, nullptr, &m); }
}  // namespace fake

int test_csharp_tls() {
    using namespace fake;
    visible = 5;  // without the interface itself: not a game with such a library
    CHECK(ph::unity_il2cpp::patch_csharp_tls(api()) == 0);
    CHECK(m_refuse.words[0] == CODE(refuse));
    visible = 6;
    CHECK(ph::unity_il2cpp::patch_csharp_tls(api()) == 2);
    CHECK(m_refuse.words[0] != CODE(refuse) && m_refuse.words[1] == m_refuse.words[0]);
    CHECK(m_child.words[0] == m_refuse.words[0] && m_child.words[1] == CODE(invoker));  // older layout
    CHECK(!m_abstract.words[0]);
    CHECK(m_two.words[0] == CODE(other) && m_stranger.words[0] == CODE(other));
    int self = 0;
    call(m_refuse, &self);  // the original ran once, and its refusal went nowhere
    CHECK(refusals == 1);
    call(m_child, &self);  // what an original stores is kept
    CHECK(self == 1);
    return 0;
}

// A made-up libunity: one page of "code" and one of data, whose zero-initialized part holds two
// UnityTls tables with one different entry before the verify one, as in the real library.
int test_unity_tables() {
    auto* mem = static_cast<uint8_t*>(mmap(nullptr, 0x2000, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0));
    CHECK(mem != MAP_FAILED);
    const auto base = reinterpret_cast<uintptr_t>(mem);
    ElfW(Phdr) ph[2]{};
    ph[0].p_type = ph[1].p_type = PT_LOAD;
    ph[0].p_flags = PF_R | PF_X;
    ph[0].p_vaddr = 0, ph[0].p_memsz = ph[0].p_filesz = 0x1000;
    ph[1].p_flags = PF_R | PF_W;
    ph[1].p_vaddr = 0x1000, ph[1].p_filesz = 0x400, ph[1].p_memsz = 0x1000;
    const ph::got::Library unity{base, ph, 2, "libunity.so"};
    auto table = [&](size_t off, uintptr_t code) {
        auto* w = reinterpret_cast<uint64_t*>(mem + off);
        w[0] = 1, w[1] = uint64_t{3} << 32 | 2;
        for (size_t i = 0; i < 34; i++) w[2 + i] = code + 16 * i;
        return w + 2;
    };
    CHECK(ph::unity_il2cpp::patch_unity_tables(unity) == 0);  // not built yet
    uint64_t* initialized = table(0x1100, base + 0x100);  // same bytes, but not in the zero-initialized part
    uint64_t* foreign = table(0x1c00, base + 0x5000);  // entries that are not libunity code
    uint64_t* dotnet = table(0x1500, base + 0x100);
    dotnet[16] = base + 0x800;
    CHECK(ph::unity_il2cpp::patch_unity_tables(unity) == 1);
    uint64_t* curl = table(0x1808, base + 0x100);
    CHECK(ph::unity_il2cpp::patch_unity_tables(unity) == 2);
    CHECK(ph::unity_il2cpp::patch_unity_tables(unity) == 2);  // again: still two, nothing stacked
    CHECK(curl[21] == dotnet[21] && curl[21] != base + 0x100 + 16 * 21);
    CHECK(curl[20] == base + 0x100 + 16 * 20 && curl[22] == base + 0x100 + 16 * 22);
    CHECK(initialized[21] == base + 0x100 + 16 * 21 && foreign[21] == base + 0x5000 + 16 * 21);
    munmap(mem, 0x2000);
    return 0;
}

int main() {
    if (test_csharp_tls() || test_unity_tables()) return 1;
    // Same layout as the library: the export at 0x14ae0a8 is `b 0x14ffe74`; there
    // `adrp x8, 0x34f7000; str x0, [x8, #0x2f0]; ret`. A 4 KiB-aligned buffer keeps the page math.
    const size_t export_at = 0x0a8, impl_at = 0x0a8 + (0x14ffe74 - 0x14ae0a8);
    auto* buf = static_cast<uint8_t*>(aligned_alloc(4096, 0x53000));
    CHECK(buf != nullptr);
    memset(buf, 0, 0x53000);
    auto put = [&](size_t off, uint32_t insn) { memcpy(buf + off, &insn, 4); };
    put(export_at, 0x14014773);  // b
    put(impl_at, 0x9000ffc8);    // adrp x8, +0x1ff8000
    put(impl_at + 4, 0xf9017900);  // str x0, [x8, #0x2f0]
    put(impl_at + 8, 0xd65f03c0);  // ret
    const uintptr_t expected = (reinterpret_cast<uintptr_t>(buf + impl_at) & ~uintptr_t{0xfff}) + (0x34f7000 - 0x14ff000) + 0x2f0;
    CHECK(reinterpret_cast<uintptr_t>(ph::unity_il2cpp::interface_static(buf + export_at)) == expected);
    CHECK(reinterpret_cast<uintptr_t>(ph::unity_il2cpp::interface_static(buf + impl_at)) == expected);  // no thunk
    // Branch protection: `bti c` in front of the thunk and of the store.
    put(export_at - 4, 0xd503245f);
    put(impl_at - 4, 0xd503245f);
    put(export_at, 0x14014772);  // b to the bti
    CHECK(reinterpret_cast<uintptr_t>(ph::unity_il2cpp::interface_static(buf + export_at - 4)) == expected);
    CHECK(reinterpret_cast<uintptr_t>(ph::unity_il2cpp::interface_static(buf + impl_at - 4)) == expected);
    // Other shapes are refused: a load instead of a store (that is the getter next to it), another
    // base register, no ret.
    put(impl_at + 4, 0xf9417100);  // ldr x0, [x8, #0x2e0]
    CHECK(ph::unity_il2cpp::interface_static(buf + export_at) == nullptr);
    put(impl_at + 4, 0xf9017920);  // str x0, [x9, #0x2f0]
    CHECK(ph::unity_il2cpp::interface_static(buf + export_at) == nullptr);
    put(impl_at + 4, 0xf9017900);
    put(impl_at + 8, 0xd503201f);  // nop
    CHECK(ph::unity_il2cpp::interface_static(buf + export_at) == nullptr);
    CHECK(ph::unity_il2cpp::interface_static(nullptr) == nullptr);
    free(buf);
    printf("test_unity_il2cpp: %d checks passed\n", checks);
    return 0;
}
