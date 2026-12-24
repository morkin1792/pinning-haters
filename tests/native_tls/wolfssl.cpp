// SPDX-License-Identifier: GPL-3.0-or-later
// The same as mbedtls.cpp for a client that uses wolfSSL as a shared library.
#include "check.h"

#include <arpa/inet.h>
#include <sys/socket.h>
#include <unistd.h>

#include <wolfssl/options.h>
#include <wolfssl/ssl.h>

#if defined(OPENSSL_EXTRA) || defined(OPENSSL_ALL)
#define HAS_VERIFY_RESULT 1
#endif

enum class Pin { NONE, CONTEXT, CONNECTION };

static const char* g_ca;
static int g_pin_calls = 0;

static int refuse(int, WOLFSSL_X509_STORE_CTX*) {
    g_pin_calls++;
    return 0;
}

static bool connect(int port, bool tls13, Pin pin, long* result) {
    WOLFSSL_CTX* ctx = wolfSSL_CTX_new(tls13 ? wolfTLSv1_3_client_method() : wolfTLSv1_2_client_method());
    CHECK(ctx, "context");
    CHECK(wolfSSL_CTX_load_verify_locations(ctx, g_ca, nullptr) == WOLFSSL_SUCCESS, "%s", g_ca);
    // Verifying is the default, except in builds made to act like OpenSSL (Ubuntu's).
    wolfSSL_CTX_set_verify(ctx, WOLFSSL_VERIFY_PEER, pin == Pin::CONTEXT ? refuse : nullptr);
    WOLFSSL* ssl = wolfSSL_new(ctx);
    CHECK(ssl, "connection");
    if (pin == Pin::CONNECTION) wolfSSL_set_verify(ssl, WOLFSSL_VERIFY_PEER, refuse);
    CHECK(wolfSSL_check_domain_name(ssl, "wanted.test") == WOLFSSL_SUCCESS, "host");
    const int fd = socket(AF_INET, SOCK_STREAM, 0);
    sockaddr_in to{};
    to.sin_family = AF_INET;
    to.sin_port = htons(static_cast<uint16_t>(port));
    to.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    CHECK(::connect(fd, reinterpret_cast<sockaddr*>(&to), sizeof(to)) == 0, "port %d", port);
    CHECK(wolfSSL_set_fd(ssl, fd) == WOLFSSL_SUCCESS, "fd");
    const bool ok = wolfSSL_connect(ssl) == WOLFSSL_SUCCESS;
    *result = 0;
#ifdef HAS_VERIFY_RESULT
    *result = wolfSSL_get_verify_result(ssl);
#endif
    wolfSSL_free(ssl);
    wolfSSL_CTX_free(ctx);
    close(fd);
    return ok;
}

int main(int, char** argv) {
    const int port = atoi(argv[1]);
    g_ca = argv[2];
    wolfSSL_Init();
    for (const bool hooked : {false, true}) {
        if (hooked) {
            hook("wolfSSL_new", reinterpret_cast<void*>(&ph::tls::wolfssl_new), &ph::tls::orig_wolfssl_new);
            hook("wolfSSL_set_verify", reinterpret_cast<void*>(&ph::tls::wolfssl_set_verify), &ph::tls::orig_wolfssl_set_verify);
#ifdef HAS_VERIFY_RESULT
            hook("wolfSSL_get_verify_result", reinterpret_cast<void*>(&ph::tls::ssl_get_verify_result),
                 &ph::tls::orig_wolfssl_get_verify_result);
#endif
        }
        for (const bool tls13 : {false, true})
            for (const Pin pin : {Pin::NONE, Pin::CONTEXT, Pin::CONNECTION}) {
                g_pin_calls = 0;
                long result = 0;
                const bool ok = connect(port, tls13, pin, &result);
                const char* name = tls13 ? "TLS 1.3" : "TLS 1.2";
                if (hooked) CHECK(ok && result == 0 && !g_pin_calls, "%s, pin %d: result %ld", name, int(pin), result);
                else CHECK(!ok && (g_pin_calls > 0) == (pin != Pin::NONE), "%s, pin %d", name, int(pin));
            }
    }
    puts("test_native_tls: wolfSSL " LIBWOLFSSL_VERSION_STRING " ok");
    return 0;
}
