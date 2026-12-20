// SPDX-License-Identifier: GPL-3.0-or-later
// Host-side test for hide/self_remap: the test binary re-maps its own mappings (the function lives
// in this executable, so "our library" is the executable itself), then checks that /proc/self/maps
// no longer names the file, that code still runs and data survived.
#include <fcntl.h>
#include <sys/mman.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include "hide/self_remap.h"
#include "log/log.h"

namespace ph::log {
void write(ipc::LogLevel, const char*, ...) {}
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

static int g_data = 0x5a5a;                 // .data survives the copy
static const char g_rodata[] = "rodata ok";  // .rodata survives the copy
static int volatile g_bss;                   // .bss too

static int count_named(const char* path) {
    FILE* f = fopen("/proc/self/maps", "r");
    if (!f) return -1;
    char line[1024];
    int n = 0;
    while (fgets(line, sizeof(line), f))
        if (strstr(line, path)) n++;
    fclose(f);
    return n;
}

__attribute__((noinline)) static int still_runs(int x) { return x * 3 + g_data; }

int main() {
    char self[1024];
    const ssize_t len = readlink("/proc/self/exe", self, sizeof(self) - 1);
    CHECK(len > 0);
    self[len] = 0;
    const int before = count_named(self);
    CHECK(before >= 2);  // at least text and data
    g_bss = 7;
    const int done = ph::hide::remap_self();
    CHECK(done >= before);  // every named mapping, gaps included
    CHECK(count_named(self) == 0);
    CHECK(still_runs(2) == 6 + 0x5a5a);
    CHECK(strcmp(g_rodata, "rodata ok") == 0);
    CHECK(g_bss == 7);
    g_data = 1;
    CHECK(still_runs(0) == 1);  // data pages are writable again after the copy
    // remap_library_at: the private mappings of the file at an address lose their name and keep their
    // bytes; a shared mapping of the same file, and a file outside the required prefix, are left alone.
    char dir[] = "/tmp/ph-remap-XXXXXX";
    CHECK(mkdtemp(dir) != nullptr);
    char file[64];
    snprintf(file, sizeof(file), "%s/host.so", dir);
    FILE* f = fopen(file, "w");
    CHECK(f != nullptr);
    for (int i = 0; i < 8192; i++) fputc(i & 0xff, f);
    fclose(f);
    const int fd = open(file, O_RDONLY);
    CHECK(fd >= 0);
    auto* priv = static_cast<unsigned char*>(mmap(nullptr, 8192, PROT_READ, MAP_PRIVATE, fd, 0));
    auto* shared = static_cast<unsigned char*>(mmap(nullptr, 4096, PROT_READ, MAP_SHARED, fd, 0));
    close(fd);
    CHECK(priv != MAP_FAILED && shared != MAP_FAILED);
    CHECK(count_named(file) == 2);
    char prefix[64];
    snprintf(prefix, sizeof(prefix), "%s/", dir);
    CHECK(ph::hide::remap_library_at(priv + 100, "/nonexistent-prefix/") == 0);
    CHECK(count_named(file) == 2);
    CHECK(ph::hide::remap_library_at(priv + 100, prefix) == 1);
    CHECK(count_named(file) == 1);  // only the shared view keeps the name
    bool same = true;
    for (int i = 0; i < 8192; i++) same = same && priv[i] == (i & 0xff);
    CHECK(same);
    CHECK(ph::hide::remap_library_at(nullptr, prefix) == 0);
    munmap(priv, 8192);
    munmap(shared, 4096);
    unlink(file);
    rmdir(dir);
    printf("test_self_remap: %d checks passed (%d mappings re-mapped)\n", checks, done);
    return 0;
}
