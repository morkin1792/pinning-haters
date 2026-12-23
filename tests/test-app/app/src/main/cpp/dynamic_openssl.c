// SPDX-License-Identifier: GPL-3.0-or-later
// The native pinning an app does by hand over a *shared* OpenSSL: handshake, then ask libssl for the
// peer's certificates and compare public-key hashes with a pin list (what libcurl's
// CURLOPT_PINNEDPUBLICKEY does). libtestdyn.so imports every OpenSSL function from the bundled
// libssl.so / libcrypto.so, so each call is an import slot of this library. build_manual.sh compiles the
// same check into libtestossl.so too, with PINNED_CONNECT set: there OpenSSL is linked in and no call has
// a slot, the case of a libcurl and an OpenSSL built into one library.
#include <jni.h>
#include <netdb.h>
#include <openssl/evp.h>
#include <openssl/sha.h>
#include <openssl/ssl.h>
#include <openssl/x509.h>
#include <stdio.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

static int tcp_connect(const char* host) {
    struct addrinfo hints, *res = NULL;
    memset(&hints, 0, sizeof hints);
    hints.ai_socktype = SOCK_STREAM;
    if (getaddrinfo(host, "443", &hints, &res) != 0) return -1;
    int fd = -1;
    for (struct addrinfo* a = res; a; a = a->ai_next) {
        fd = socket(a->ai_family, a->ai_socktype, a->ai_protocol);
        if (fd < 0) continue;
        if (connect(fd, a->ai_addr, a->ai_addrlen) == 0) break;
        close(fd);
        fd = -1;
    }
    freeaddrinfo(res);
    return fd;
}

// base64(SHA-256(SubjectPublicKeyInfo)), the form of an HPKP / OkHttp / curl pin.
static int spki_pin(X509* cert, char out[64]) {
    unsigned char* der = NULL;
    const int len = i2d_X509_PUBKEY(X509_get_X509_PUBKEY(cert), &der);
    if (len <= 0) return 0;
    unsigned char digest[SHA256_DIGEST_LENGTH];
    SHA256(der, (size_t)len, digest);
    OPENSSL_free(der);
    EVP_EncodeBlock((unsigned char*)out, digest, sizeof digest);
    return 1;
}

static int pinned(X509* cert, const char* pins) {
    char pin[64];
    return cert && spki_pin(cert, pin) && strstr(pins, pin) != NULL;
}

#ifndef PINNED_CONNECT
#define PINNED_CONNECT Java_dev_pinninghaters_testapp_DynamicOpenSslCheck_connect
#endif
JNIEXPORT jstring JNICALL PINNED_CONNECT(JNIEnv* env, jclass clazz, jstring jhost, jstring jpins) {
    (void)clazz;
    char out[700] = "";
    const char* host = (*env)->GetStringUTFChars(env, jhost, NULL);
    const char* pins = (*env)->GetStringUTFChars(env, jpins, NULL);
    SSL_CTX* ctx = SSL_CTX_new(TLS_client_method());
    SSL_CTX_set_verify(ctx, SSL_VERIFY_PEER, NULL);
    SSL_CTX_load_verify_locations(ctx, NULL, "/system/etc/security/cacerts");
    const int fd = tcp_connect(host);
    SSL* ssl = fd >= 0 ? SSL_new(ctx) : NULL;
    if (!ssl) {
        snprintf(out, sizeof out, "tcp connect to %s failed", host);
    } else {
        SSL_set_fd(ssl, fd);
        SSL_set_tlsext_host_name(ssl, host);
        if (SSL_connect(ssl) != 1) {
            snprintf(out, sizeof out, "handshake failed (verify_result=%ld)", SSL_get_verify_result(ssl));
        } else {
            // Three views of the peer, each through its own getter.
            X509* owned = SSL_get1_peer_certificate(ssl);
            X509* borrowed = SSL_get0_peer_certificate(ssl);
            STACK_OF(X509)* chain = SSL_get_peer_cert_chain(ssl);
            int chain_match = 0;
            for (int i = 0; chain && i < sk_X509_num(chain); i++) chain_match |= pinned(sk_X509_value(chain, i), pins);
            char issuer[200] = "?", owned_pin[64] = "?", borrowed_pin[64] = "?";
            if (owned) {
                X509_NAME_oneline(X509_get_issuer_name(owned), issuer, sizeof issuer);
                spki_pin(owned, owned_pin);
            }
            if (borrowed) spki_pin(borrowed, borrowed_pin);
            snprintf(out, sizeof out, "chain=%d certs pinned=%s leaf_views_agree=%s leaf issuer %s",
                     chain ? sk_X509_num(chain) : 0, chain_match ? "yes" : "no",
                     strcmp(owned_pin, borrowed_pin) == 0 ? "yes" : "no", issuer);
            X509_free(owned);
        }
        SSL_free(ssl);
    }
    if (fd >= 0) close(fd);
    SSL_CTX_free(ctx);
    (*env)->ReleaseStringUTFChars(env, jhost, host);
    (*env)->ReleaseStringUTFChars(env, jpins, pins);
    return (*env)->NewStringUTF(env, out);
}
