// SPDX-License-Identifier: GPL-3.0-or-later
// mbedTLS the way apps with their own native code ship it: linked into this one library with none of its
// functions exported (-Wl,--exclude-libs,ALL), so there is no import slot to rewrite. A handshake to an
// untrusted-root host that asks for a valid chain and has a pin in the verify callback. Untargeted it
// fails; targeted, module/jni/tls/mbedtls_static.cpp takes the callback's place.
#include <jni.h>
#include <mbedtls/ctr_drbg.h>
#include <mbedtls/entropy.h>
#include <mbedtls/error.h>
#include <mbedtls/net_sockets.h>
#include <mbedtls/ssl.h>
#include <mbedtls/version.h>
#include <psa/crypto.h>
#include <stdio.h>

static int no_certificate_is_the_pinned_one(void* arg, mbedtls_x509_crt* crt, int depth, uint32_t* flags) {
    (void)arg;
    (void)crt;
    if (depth == 0) *flags |= MBEDTLS_X509_BADCERT_OTHER;
    return 0;
}

JNIEXPORT jstring JNICALL Java_dev_pinninghaters_testapp_StaticMbedTlsCheck_connect(JNIEnv* env, jclass clazz,
                                                                                    jstring jhost) {
    (void)clazz;
    char out[300], why[120] = "";
    const char* host = (*env)->GetStringUTFChars(env, jhost, NULL);
    mbedtls_net_context net;
    mbedtls_ssl_context ssl;
    mbedtls_ssl_config conf;
    mbedtls_x509_crt roots;
    mbedtls_entropy_context entropy;
    mbedtls_ctr_drbg_context random;
    mbedtls_net_init(&net);
    mbedtls_ssl_init(&ssl);
    mbedtls_ssl_config_init(&conf);
    mbedtls_x509_crt_init(&roots);
    mbedtls_entropy_init(&entropy);
    mbedtls_ctr_drbg_init(&random);
    psa_crypto_init();
    mbedtls_x509_crt_parse_path(&roots, "/system/etc/security/cacerts");
    int ret = mbedtls_ctr_drbg_seed(&random, mbedtls_entropy_func, &entropy, NULL, 0);
    if (!ret) ret = mbedtls_net_connect(&net, host, "443", MBEDTLS_NET_PROTO_TCP);
    if (!ret)
        ret = mbedtls_ssl_config_defaults(&conf, MBEDTLS_SSL_IS_CLIENT, MBEDTLS_SSL_TRANSPORT_STREAM,
                                          MBEDTLS_SSL_PRESET_DEFAULT);
    mbedtls_ssl_conf_rng(&conf, mbedtls_ctr_drbg_random, &random);
    mbedtls_ssl_conf_ca_chain(&conf, &roots, NULL);
    mbedtls_ssl_conf_verify(&conf, no_certificate_is_the_pinned_one, NULL);
    if (!ret) ret = mbedtls_ssl_setup(&ssl, &conf);
    if (!ret) ret = mbedtls_ssl_set_hostname(&ssl, host);
    mbedtls_ssl_set_bio(&ssl, &net, mbedtls_net_send, mbedtls_net_recv, NULL);
    if (!ret) ret = mbedtls_ssl_handshake(&ssl);
    const uint32_t flags = mbedtls_ssl_get_verify_result(&ssl);
    if (ret) mbedtls_strerror(ret, why, sizeof why);
    snprintf(out, sizeof out, "%s, %s: %s, verify_result=0x%x", MBEDTLS_VERSION_STRING_FULL, mbedtls_ssl_get_version(&ssl),
             ret ? why : "connected", (unsigned)flags);
    mbedtls_ssl_free(&ssl);
    mbedtls_ssl_config_free(&conf);
    mbedtls_x509_crt_free(&roots);
    mbedtls_ctr_drbg_free(&random);
    mbedtls_entropy_free(&entropy);
    mbedtls_net_free(&net);
    (*env)->ReleaseStringUTFChars(env, jhost, host);
    return (*env)->NewStringUTF(env, out);
}
