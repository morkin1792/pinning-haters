// SPDX-License-Identifier: GPL-3.0-or-later
// pinning-haters — Zygisk-based TLS certificate pinning bypass for Android.
// Copyright (C) 2026 morkin1792 and contributors.
//
// This program is free software: you can redistribute it and/or modify it under the terms of the
// GNU General Public License as published by the Free Software Foundation, either version 3 of the
// License, or (at your option) any later version. This program is distributed WITHOUT ANY WARRANTY;
// see <https://www.gnu.org/licenses/> for details.
#include "http_engine.h"

#include <stdio.h>
#include <string.h>

#include "../log/log.h"
#include "jni_table.h"

namespace ph::http_engine {

namespace {

// ---- trust --------------------------------------------------------------------------------------

// Why the CA is not in Cronet's test store (nullptr: it is), and the member that was missing. The
// initial value stands when no CA list came from the companion at all.
const char* g_trust_reason = "no_proxy_ca";
const char* g_trust_step = "X509Util";

struct Jni {
    JNIEnv* env;
    // Did the last call work? An exception is dropped here, so none is ever pending for the next one.
    bool ok() {
        if (!env->ExceptionCheck()) return true;
        env->ExceptionClear();
        return false;
    }
    template <typename T>
    T checked(T v) { return ok() ? v : nullptr; }

    jclass cls(const char* name) { return checked(env->FindClass(name)); }
    jmethodID method(jclass c, const char* name, const char* sig) { return checked(env->GetMethodID(c, name, sig)); }
    jmethodID smethod(jclass c, const char* name, const char* sig) { return checked(env->GetStaticMethodID(c, name, sig)); }
    jobject sfield(jclass c, const char* name, const char* sig) {
        const jfieldID f = checked(env->GetStaticFieldID(c, name, sig));
        return f ? checked(env->GetStaticObjectField(c, f)) : nullptr;
    }
};

// java.security.cert.X509Certificate from DER, or nullptr.
jobject parse_certificate(Jni& j, const uint8_t* der, uint32_t len) {
    const jclass factory_cls = j.cls("java/security/cert/CertificateFactory");
    const jclass stream_cls = j.cls("java/io/ByteArrayInputStream");
    if (!factory_cls || !stream_cls) return nullptr;
    const jmethodID get = j.smethod(factory_cls, "getInstance", "(Ljava/lang/String;)Ljava/security/cert/CertificateFactory;");
    const jmethodID generate = j.method(factory_cls, "generateCertificate", "(Ljava/io/InputStream;)Ljava/security/cert/Certificate;");
    const jmethodID stream_init = j.method(stream_cls, "<init>", "([B)V");
    if (!get || !generate || !stream_init) return nullptr;
    const jstring type = j.checked(j.env->NewStringUTF("X.509"));
    const jobject factory = type ? j.checked(j.env->CallStaticObjectMethod(factory_cls, get, type)) : nullptr;
    const jbyteArray bytes = j.checked(j.env->NewByteArray(static_cast<jsize>(len)));
    if (!factory || !bytes) return nullptr;
    j.env->SetByteArrayRegion(bytes, 0, static_cast<jsize>(len), reinterpret_cast<const jbyte*>(der));
    const jobject stream = j.ok() ? j.checked(j.env->NewObject(stream_cls, stream_init, bytes)) : nullptr;
    return stream ? j.checked(j.env->CallObjectMethod(factory, generate, stream)) : nullptr;
}

// How many certificates of `cas` went into the java.security.KeyStore.
int fill(Jni& j, jobject store, const uint8_t* cas, size_t size) {
    const jclass store_cls = j.cls("java/security/KeyStore");
    const jmethodID set = store_cls ? j.method(store_cls, "setCertificateEntry",
                                               "(Ljava/lang/String;Ljava/security/cert/Certificate;)V") : nullptr;
    if (!set) return 0;
    int added = 0;
    for (size_t off = 0; off + 4 <= size;) {
        uint32_t len;
        memcpy(&len, cas + off, 4);
        off += 4;
        if (len > size - off) break;
        if (j.env->PushLocalFrame(16) != 0) {
            j.ok();
            break;
        }
        if (const jobject cert = parse_certificate(j, cas + off, len)) {
            char alias[24];
            snprintf(alias, sizeof(alias), "root_cert_%d", added);  // the name Cronet itself gives them
            const jstring name = j.checked(j.env->NewStringUTF(alias));
            if (name) {
                j.env->CallVoidMethod(store, set, name, cert);
                if (j.ok()) added++;
            }
        }
        j.env->PopLocalFrame(nullptr);
        off += len;
    }
    return added;
}

// The test store's Java side comes in two layouts. Which one a phone has depends on its module version,
// not on its Android version, so the class says it: both names are tried, then the methods. Cronet's
// own addTestRootCertificate is not used because it needs the application context, which does not
// exist yet. sLock is not taken: no other thread can use the class yet. Returns nullptr, or the name
// of what is missing.
const char* put_in_test_store(Jni& j, const uint8_t* cas, size_t size) {
    jclass util = j.cls("android/net/http/internal/org/chromium/net/X509Util");
    if (!util) util = j.cls("android/net/connectivity/org/chromium/net/X509Util");
    if (!util) return "X509Util";
    constexpr const char* kStore = "Ljava/security/KeyStore;";

    if (const jmethodID get_store = j.smethod(util, "getTestKeyStore", "()Ljava/security/KeyStore;")) {
        const jobject store = j.checked(j.env->CallStaticObjectMethod(util, get_store));
        if (!store) return "getTestKeyStore";
        const jobject verifier = j.sfield(util, "sTestCertVerifier",
                                          "Landroid/net/http/internal/org/chromium/net/X509Util$CertificateVerifierHolder;");
        if (!verifier) return "sTestCertVerifier";
        const jclass verifier_cls = j.env->GetObjectClass(verifier);
        const jmethodID reinitialize = j.method(verifier_cls, "reinitialize", "()V");
        if (!reinitialize) return "reinitialize";
        if (!fill(j, store, cas, size)) return "setCertificateEntry";
        j.env->CallVoidMethod(verifier, reinitialize);
        return j.ok() ? nullptr : "reinitialize";
    }

    const jmethodID init = j.smethod(util, "ensureTestInitializedLocked", "()V");
    const jmethodID reload = j.smethod(util, "reloadTestTrustManager", "()V");
    if (!init || !reload) return "reloadTestTrustManager";
    j.env->CallStaticVoidMethod(util, init);
    if (!j.ok()) return "ensureTestInitializedLocked";
    const jobject store = j.sfield(util, "sTestKeyStore", kStore);
    if (!store) return "sTestKeyStore";
    if (!fill(j, store, cas, size)) return "setCertificateEntry";
    j.env->CallStaticVoidMethod(util, reload);
    return j.ok() ? nullptr : "reloadTestTrustManager";
}

void add_pkp(JNIEnv*, jclass, jlong, jobject, jobject, jboolean, jlong) {}

// The library when Zygote already loaded it, as Android 17 does.
bool find_preloaded(got::Library* out) {
    out->phdr = nullptr;
    got::for_each_library(
        [](const got::Library& lib, void* ctx) {
            constexpr char kModule[] = "/apex/com.android.tethering/";
            if (strncmp(lib.path, kModule, sizeof(kModule) - 1) != 0) return false;
            const char* base = got::basename_of(lib.path);
            if (!strstr(base, "cronet") && !strstr(base, "libhttpengine.so")) return false;
            *static_cast<got::Library*>(ctx) = lib;
            return true;
        },
        out);
    return out->phdr != nullptr;
}

// ---- pins ---------------------------------------------------------------------------------------

// A library that was loaded before this module ran has registered its methods already and does not read
// the table again; add_roots then registers the one method anew instead.
enum class Preloaded { NO, PATCHED, FAILED } g_preloaded = Preloaded::NO;

// CronetUrlRequestContext.addPkp(long adapter, host, byte[][] hashes, boolean subdomains, long expiry).
// JNI code generators have declared the two reference arguments by type and as plain objects. The
// method's own name is generated and changes.
bool is_add_pkp(const char*, const char* signature) {
    return strcmp(signature, "(JLjava/lang/String;[[BZJ)V") == 0 ||
           strcmp(signature, "(JLjava/lang/Object;Ljava/lang/Object;ZJ)V") == 0;
}

}  // namespace

void** locate_add_pkp_slot(const got::Library& lib) { return jni_table::find_method(lib, is_add_pkp); }

bool register_add_pkp(JNIEnv* env, const got::Library& lib) {
    void** slot = locate_add_pkp_slot(lib);
    if (!slot) return false;
    JNINativeMethod method;
    memcpy(&method, slot - 2, sizeof(method));  // the library's own row: name and signature stay
    method.fnPtr = reinterpret_cast<void*>(&add_pkp);
    Jni j{env};
    constexpr const char* kNatives[] = {"android/net/http/internal/J/N", "android/net/connectivity/J/N"};
    for (const char* name : kNatives) {
        const jclass natives = j.cls(name);
        const bool done = natives && env->RegisterNatives(natives, &method, 1) == 0;
        if (j.ok() && done) return true;
    }
    return false;
}

void add_roots(JNIEnv* env, const uint8_t* cas, size_t size) {
    got::Library lib;
    if (find_preloaded(&lib)) g_preloaded = register_add_pkp(env, lib) ? Preloaded::PATCHED : Preloaded::FAILED;
    g_trust_reason = size ? "contract_missing" : "no_proxy_ca";
    g_trust_step = "X509Util";
    if (!size) return;
    Jni j{env};
    if (env->PushLocalFrame(32) != 0) {
        j.ok();
        return;
    }
    g_trust_step = put_in_test_store(j, cas, size);
    if (!g_trust_step) g_trust_reason = nullptr;
    env->PopLocalFrame(nullptr);
}

namespace {

bool part_of_android(const got::Library& lib) { return strncmp(lib.path, "/apex/", 6) == 0; }

PatternResult drop_pins(const got::Library& lib) {
    void** slot = locate_add_pkp_slot(lib);
    return slot && got::hook_slot(lib, slot, reinterpret_cast<void*>(&add_pkp)) ? PatternResult::APPLIED
                                                                                : PatternResult::FAILED;
}

}  // namespace

// The file names overlap, so where the library is says which of the two rows it belongs to.
PatternResult install_app_cronet(const got::Library& lib) {
    return part_of_android(lib) ? PatternResult::ABSENT : drop_pins(lib);
}

PatternResult install(const got::Library& lib) {
    if (!part_of_android(lib)) return PatternResult::ABSENT;
    if (!g_trust_reason)
        log::coverage(SurfaceId::HTTP_ENGINE, "present=yes reachable=yes applied=1 target=X509Util");
    else
        log::coverage(SurfaceId::HTTP_ENGINE, "present=yes reachable=no reason=%s target=%s", g_trust_reason, g_trust_step);
    if (g_preloaded != Preloaded::NO)
        return g_preloaded == Preloaded::PATCHED ? PatternResult::APPLIED : PatternResult::FAILED;
    return drop_pins(lib);
}

}  // namespace ph::http_engine
