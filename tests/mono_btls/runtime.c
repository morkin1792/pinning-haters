// SPDX-License-Identifier: GPL-3.0-or-later
// Stand-in for libmonosgen-2.0.so: resolves native functions by name, as P/Invoke does.
#define _GNU_SOURCE
#include <dlfcn.h>
void* runtime_symbol(void* library, const char* name) { return dlsym(library, name); }
