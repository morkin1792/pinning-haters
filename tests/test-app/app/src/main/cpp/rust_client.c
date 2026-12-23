// SPDX-License-Identifier: GPL-3.0-or-later
// JNI entry of RustCheck: calls the Rust library of tests/rust_roots.
#include <jni.h>
#include <stddef.h>

const char* rust_client(int form, const char* address, const char* name);

JNIEXPORT jstring JNICALL Java_dev_pinninghaters_testapp_RustCheck_connect(JNIEnv* env, jclass clazz, jint form,
                                                                           jstring jaddress, jstring jname) {
    (void)clazz;
    const char* address = (*env)->GetStringUTFChars(env, jaddress, NULL);
    const char* name = (*env)->GetStringUTFChars(env, jname, NULL);
    const char* why = rust_client(form, address, name);
    (*env)->ReleaseStringUTFChars(env, jaddress, address);
    (*env)->ReleaseStringUTFChars(env, jname, name);
    return why ? (*env)->NewStringUTF(env, why) : NULL;
}
