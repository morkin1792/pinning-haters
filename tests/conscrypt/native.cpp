// SPDX-License-Identifier: GPL-3.0-or-later
// Main's native half: opens Conscrypt's library as Android's loader would, runs the backend over it before
// its JNI_OnLoad, and stands in for the companion that fetches real chains.
#include <dlfcn.h>
#include <jni.h>
#include <string.h>

#include "got/got_hook.h"
#include "log/log.h"
#include "tls/conscrypt_chain.h"
#include "tls/peer_chain.h"
#include "tls/tls_hooks.h"

namespace ph::log {
void write(ipc::LogLevel, const char*, ...) {}
void coverage(SurfaceId, const char*, ...) {}
}  // namespace ph::log

static ph::tls::RealChain g_real;

namespace ph::tls {
const RealChain* real_chain_for(const char* host, uint16_t port) {
    return strcmp(host, "served.test") == 0 && port == 443 ? &g_real : nullptr;
}
}  // namespace ph::tls

extern "C" JNIEXPORT jboolean JNICALL Java_Main_install(JNIEnv* env, jclass, jstring path) {
    const char* p = env->GetStringUTFChars(path, nullptr);
    ph::got::Library lib;
    const bool ok = dlopen(p, RTLD_NOW) && ph::got::find_library(ph::got::basename_of(p), &lib) &&
                    ph::conscrypt_chain::install(lib) == ph::PatternResult::APPLIED;
    env->ReleaseStringUTFChars(path, p);
    return ok;
}

extern "C" JNIEXPORT void JNICALL Java_Main_addReal(JNIEnv* env, jclass, jbyteArray der) {
    std::string s(static_cast<size_t>(env->GetArrayLength(der)), '\0');
    env->GetByteArrayRegion(der, 0, static_cast<jsize>(s.size()), reinterpret_cast<jbyte*>(s.data()));
    g_real.ders.push_back(s);
}
