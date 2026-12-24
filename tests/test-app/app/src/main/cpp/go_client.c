// SPDX-License-Identifier: GPL-3.0-or-later
// JNI entry of GoCheck: calls the Go library of tests/go_tls/fixture.
#include <jni.h>
#include <stdlib.h>

char* go_connect(const char* address, const char* server, const char* pins);

JNIEXPORT jstring JNICALL Java_dev_pinninghaters_testapp_GoCheck_connect(JNIEnv* env, jclass clazz, jstring jaddress,
                                                                         jstring jserver, jstring jpins) {
    (void)clazz;
    const char* address = (*env)->GetStringUTFChars(env, jaddress, NULL);
    const char* server = (*env)->GetStringUTFChars(env, jserver, NULL);
    const char* pins = (*env)->GetStringUTFChars(env, jpins, NULL);
    char* why = go_connect(address, server, pins);
    (*env)->ReleaseStringUTFChars(env, jaddress, address);
    (*env)->ReleaseStringUTFChars(env, jserver, server);
    (*env)->ReleaseStringUTFChars(env, jpins, pins);
    jstring result = why ? (*env)->NewStringUTF(env, why) : NULL;
    free(why);
    return result;
}
