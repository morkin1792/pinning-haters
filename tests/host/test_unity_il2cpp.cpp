// SPDX-License-Identifier: GPL-3.0-or-later
// interface_static: decoding where il2cpp_unity_install_unitytls_interface stores libunity's UnityTls
// table. The instruction words are the ones of Unity 6000.7's libil2cpp (arm64); the decoder never
// executes them, so the host architecture does not matter.
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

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

int main() {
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
