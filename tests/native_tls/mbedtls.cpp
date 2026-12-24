// SPDX-License-Identifier: GPL-3.0-or-later
// A client that uses mbedTLS as a shared library, against a server whose certificate is signed by nobody
// it trusts and names another host: refused as it is, accepted with the module's hooks in place. With HIDDEN
// mbedTLS is part of the client and there is nothing to import.
#include "check.h"
#ifdef HIDDEN
#include "tls/mbedtls_static.h"
#endif

#include <mbedtls/net_sockets.h>
#include <mbedtls/ssl.h>
#include <mbedtls/version.h>
#include <mbedtls/x509_crt.h>
#if MBEDTLS_VERSION_MAJOR < 4
#include <mbedtls/ctr_drbg.h>
#include <mbedtls/entropy.h>
#endif
#if MBEDTLS_VERSION_MAJOR >= 3
#include <psa/crypto.h>
#endif

enum class Pin { NONE, CONFIG, CONNECTION };

static const char* g_ca;
static int g_pin_calls = 0;

static int refuse(void*, mbedtls_x509_crt*, int, uint32_t* flags) {
    g_pin_calls++;
    *flags |= MBEDTLS_X509_BADCERT_OTHER;
    return 0;
}

// 0, or mbedTLS's error. *result is what the app reads after a finished handshake.
static int connect(const char* port, bool tls13, Pin pin, uint32_t* result) {
    mbedtls_net_context net;
    mbedtls_ssl_context ssl;
    mbedtls_ssl_config conf;
    mbedtls_x509_crt ca;
    mbedtls_net_init(&net);
    mbedtls_ssl_init(&ssl);
    mbedtls_ssl_config_init(&conf);
    mbedtls_x509_crt_init(&ca);
    CHECK(mbedtls_x509_crt_parse_file(&ca, g_ca) == 0, "%s", g_ca);
    CHECK(mbedtls_net_connect(&net, "127.0.0.1", port, MBEDTLS_NET_PROTO_TCP) == 0, "port %s", port);
    CHECK(mbedtls_ssl_config_defaults(&conf, MBEDTLS_SSL_IS_CLIENT, MBEDTLS_SSL_TRANSPORT_STREAM,
                                      MBEDTLS_SSL_PRESET_DEFAULT) == 0, "config");
#if MBEDTLS_VERSION_MAJOR < 4
    mbedtls_entropy_context entropy;
    mbedtls_ctr_drbg_context drbg;
    mbedtls_entropy_init(&entropy);
    mbedtls_ctr_drbg_init(&drbg);
    CHECK(mbedtls_ctr_drbg_seed(&drbg, mbedtls_entropy_func, &entropy, nullptr, 0) == 0, "seed");
    mbedtls_ssl_conf_rng(&conf, mbedtls_ctr_drbg_random, &drbg);
#endif
#if MBEDTLS_VERSION_NUMBER >= 0x03020000
    const auto version = tls13 ? MBEDTLS_SSL_VERSION_TLS1_3 : MBEDTLS_SSL_VERSION_TLS1_2;
    mbedtls_ssl_conf_min_tls_version(&conf, version);
    mbedtls_ssl_conf_max_tls_version(&conf, version);
#else
    (void)tls13;
#endif
    mbedtls_ssl_conf_ca_chain(&conf, &ca, nullptr);
    if (pin == Pin::CONFIG) mbedtls_ssl_conf_verify(&conf, refuse, nullptr);
    CHECK(mbedtls_ssl_setup(&ssl, &conf) == 0, "setup");
#if MBEDTLS_VERSION_NUMBER >= 0x021c0000
    if (pin == Pin::CONNECTION) mbedtls_ssl_set_verify(&ssl, refuse, nullptr);
#endif
    CHECK(mbedtls_ssl_set_hostname(&ssl, "wanted.test") == 0, "host");
    mbedtls_ssl_set_bio(&ssl, &net, mbedtls_net_send, mbedtls_net_recv, nullptr);
    int ret;
    do ret = mbedtls_ssl_handshake(&ssl);
    while (ret == MBEDTLS_ERR_SSL_WANT_READ || ret == MBEDTLS_ERR_SSL_WANT_WRITE);
    *result = mbedtls_ssl_get_verify_result(&ssl);
    mbedtls_ssl_free(&ssl);
    mbedtls_ssl_config_free(&conf);
    mbedtls_x509_crt_free(&ca);
    mbedtls_net_free(&net);
#if MBEDTLS_VERSION_MAJOR < 4
    mbedtls_ctr_drbg_free(&drbg);
    mbedtls_entropy_free(&entropy);
#endif
    return ret;
}

// mbedTLS 3.6.0 forgets the per-connection callback in TLS 1.3.
static bool pin_is_asked(bool tls13, Pin pin) {
    return pin == Pin::CONFIG || (pin == Pin::CONNECTION && !(tls13 && MBEDTLS_VERSION_NUMBER < 0x03060100));
}

int main(int, char** argv) {
    const char* port = argv[1];
    g_ca = argv[2];
#if MBEDTLS_VERSION_MAJOR >= 3
    CHECK(psa_crypto_init() == PSA_SUCCESS, "psa");
#endif
    const bool versions[] = {false, true};
    const Pin pins[] = {Pin::NONE, Pin::CONFIG, Pin::CONNECTION};
    for (const bool hooked : {false, true}) {
        if (hooked) {
#ifdef HIDDEN
            const ph::got::Library self = client();
            const auto result = ph::mbedtls_static::install(self);
            if (MBEDTLS_VERSION_MAJOR >= 4) {
                CHECK(result == ph::PatternResult::ABSENT, "tables of 4.x");
                puts("test_native_tls: mbedTLS " MBEDTLS_VERSION_STRING " left alone");
                return 0;
            }
            CHECK(result == ph::PatternResult::APPLIED && ph::mbedtls_static::install(self) == result, "install");
        }
#else
            hook("mbedtls_ssl_setup", reinterpret_cast<void*>(&ph::tls::mbedtls_ssl_setup), &ph::tls::orig_mbedtls_ssl_setup);
#if MBEDTLS_VERSION_NUMBER >= 0x021c0000
            hook("mbedtls_ssl_set_verify", reinterpret_cast<void*>(&ph::tls::mbedtls_ssl_set_verify),
                 &ph::tls::orig_mbedtls_ssl_set_verify);
#endif
        }
#endif
        for (const bool tls13 : versions) {
#ifndef MBEDTLS_SSL_PROTO_TLS1_3
            if (tls13) continue;
#endif
            for (const Pin pin : pins) {
                if (MBEDTLS_VERSION_NUMBER < 0x021c0000 && pin == Pin::CONNECTION) continue;
                g_pin_calls = 0;
                uint32_t result = 0;
                const int ret = connect(port, tls13, pin, &result);
                const char* name = tls13 ? "TLS 1.3" : "TLS 1.2";
                if (hooked)
                    CHECK(ret == 0 && result == 0 && !g_pin_calls, "%s, pin %d: -0x%x, flags 0x%x", name, int(pin), -ret, result);
                else
                    CHECK(ret == MBEDTLS_ERR_X509_CERT_VERIFY_FAILED && (g_pin_calls > 0) == pin_is_asked(tls13, pin),
                          "%s, pin %d: -0x%x", name, int(pin), -ret);
            }
        }
    }
    puts("test_native_tls: mbedTLS " MBEDTLS_VERSION_STRING " ok"
#ifndef MBEDTLS_SSL_PROTO_TLS1_3
         " (TLS 1.2 only)"
#endif
    );
    return 0;
}
