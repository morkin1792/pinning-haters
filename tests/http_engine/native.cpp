// SPDX-License-Identifier: GPL-3.0-or-later
// Main.addRoots for the host JVM: runs add_roots, then reads its outcome from the coverage line that
// install() writes for a system library. Main.registerPins and Main.replacePins: a library that has
// registered its pin method already, and the module registering its own over it.
#include <jni.h>
#include <stdarg.h>
#include <stdio.h>
#include <string.h>

#include "log/log.h"
#include "tls/http_engine.h"

static char g_line[256];

namespace ph::log {
void write(ipc::LogLevel, const char*, ...) {}
void coverage(SurfaceId, const char* fmt, ...) {
    va_list args;
    va_start(args, fmt);
    vsnprintf(g_line, sizeof(g_line), fmt, args);
    va_end(args);
}
}  // namespace ph::log

static int g_pins = 0;
static void original_add_pkp(JNIEnv*, jclass, jlong, jobject, jobject, jboolean, jlong) { g_pins++; }

static char g_name_classic[] = "MB198bG8", g_sig_classic[] = "(JLjava/lang/String;[[BZJ)V";
static char g_name_current[] = "Muq3ic6p", g_sig_current[] = "(JLjava/lang/Object;Ljava/lang/Object;ZJ)V";
static const JNINativeMethod kRows[] = {
    {g_name_classic, g_sig_classic, reinterpret_cast<void*>(&original_add_pkp)},
    {g_name_current, g_sig_current, reinterpret_cast<void*>(&original_add_pkp)},
};

extern "C" JNIEXPORT void JNICALL Java_Main_registerPins(JNIEnv* env, jclass, jclass natives, jboolean current) {
    env->RegisterNatives(natives, &kRows[current ? 1 : 0], 1);
}

extern "C" JNIEXPORT jboolean JNICALL Java_Main_replacePins(JNIEnv* env, jclass, jboolean current) {
    ph::got::Library lib;
    if (!ph::got::find_library("libcheck.so", &lib)) return JNI_FALSE;
    // This library, with a writable segment that holds only the wanted row.
    ElfW(Phdr) phdr[32];
    uint16_t n = 0;
    for (uint16_t i = 0; i < lib.phnum && n < 31; i++)
        if (lib.phdr[i].p_type == PT_LOAD) {
            phdr[n] = lib.phdr[i];
            phdr[n++].p_flags &= ~static_cast<uint32_t>(PF_W);
        }
    phdr[n] = {};
    phdr[n].p_type = PT_LOAD;
    phdr[n].p_flags = PF_R | PF_W;
    phdr[n].p_vaddr = reinterpret_cast<uintptr_t>(&kRows[current ? 1 : 0]) - lib.bias;
    phdr[n].p_filesz = phdr[n].p_memsz = sizeof(kRows[0]);
    lib.phdr = phdr;
    lib.phnum = static_cast<uint16_t>(n + 1);
    return ph::http_engine::register_add_pkp(env, lib);
}

extern "C" JNIEXPORT jint JNICALL Java_Main_pins(JNIEnv*, jclass) { return g_pins; }

extern "C" JNIEXPORT jstring JNICALL Java_Main_addRoots(JNIEnv* env, jclass, jbyteArray cas) {
    jbyte* bytes = env->GetByteArrayElements(cas, nullptr);
    ph::http_engine::add_roots(env, reinterpret_cast<const uint8_t*>(bytes), static_cast<size_t>(env->GetArrayLength(cas)));
    env->ReleaseByteArrayElements(cas, bytes, JNI_ABORT);
    ph::got::Library lib{};  // no segments: only the trust line matters here
    snprintf(lib.path, sizeof(lib.path), "/apex/com.android.tethering/lib64/libhttpengine.so");
    ph::http_engine::install(lib);
    char reason[64], step[64], out[136] = "ok";
    if (sscanf(g_line, "present=yes reachable=no reason=%63s target=%63s", reason, step) == 2)
        snprintf(out, sizeof(out), "%s %s", reason, step);
    return env->NewStringUTF(out);
}
