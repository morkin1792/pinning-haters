// SPDX-License-Identifier: GPL-3.0-or-later
// real_chain for a statically linked OpenSSL (tls/bundled_chain.cpp): after a real handshake, a client
// that reads the peer's certificate sees the real server's. The members it swaps are the same in a
// shared build, so an ordinary libssl.so serves here.
#include "check.h"

#include <arpa/inet.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

#include <openssl/pem.h>
#include <openssl/ssl.h>

#include <string>

#include "tls/peer_chain.h"

static ph::tls::RealChain g_real;
static std::string g_asked;

namespace ph::tls {
const RealChain* real_chain_for(const char* host, uint16_t port) {
    g_asked = std::string(host) + ":" + std::to_string(port);
    return &g_real;
}
uint16_t peer_port_of_fd(int) { return 4433; }
}  // namespace ph::tls

static std::string der(X509* x) {
    unsigned char* out = nullptr;
    const int n = i2d_X509(x, &out);
    CHECK(n > 0, "i2d_X509");
    std::string s(reinterpret_cast<char*>(out), static_cast<size_t>(n));
    OPENSSL_free(out);
    return s;
}

static std::string leaf(const SSL* ssl) {
    X509* x = SSL_get_peer_certificate(ssl);
    CHECK(x, "no peer certificate");
    const std::string s = der(x);
    X509_free(x);
    return s;
}

static void check_real(const SSL* ssl, const char* when) {
    CHECK(leaf(ssl) == g_real.ders[0], "%s: leaf", when);
    STACK_OF(X509)* chain = SSL_get_peer_cert_chain(ssl);
    CHECK(chain && sk_X509_num(chain) == static_cast<int>(g_real.ders.size()), "%s: chain length", when);
    for (int i = 0; i < sk_X509_num(chain); i++) CHECK(der(sk_X509_value(chain, i)) == g_real.ders[i], "%s: chain", when);
}

// A finished handshake, plus one exchange so that TLS 1.3 session tickets have arrived.
static SSL* connect(SSL_CTX* ctx, int port, int version, SSL_SESSION* resume) {
    const int fd = socket(AF_INET, SOCK_STREAM, 0);
    sockaddr_in to{};
    to.sin_family = AF_INET;
    to.sin_port = htons(static_cast<uint16_t>(port));
    to.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    CHECK(::connect(fd, reinterpret_cast<sockaddr*>(&to), sizeof(to)) == 0, "port %d", port);
    SSL* ssl = SSL_new(ctx);
    SSL_set_fd(ssl, fd);
    SSL_set_min_proto_version(ssl, version);
    SSL_set_max_proto_version(ssl, version);
    SSL_set_tlsext_host_name(ssl, "wanted.test");
    if (resume) CHECK(SSL_set_session(ssl, resume) == 1, "session");
    CHECK(SSL_connect(ssl) == 1, "handshake");
    return ssl;
}

static void exchange(SSL* ssl) {
    static const char request[] = "GET / HTTP/1.0\r\n\r\n";
    CHECK(SSL_write(ssl, request, sizeof(request) - 1) > 0, "write");
    char buffer[4096];
    size_t total = 0;
    for (int n; (n = SSL_read(ssl, buffer, sizeof(buffer))) > 0;) total += static_cast<size_t>(n);
    CHECK(total > 0, "read");
}

static void finish(SSL* ssl) {
    const int fd = SSL_get_fd(ssl);
    SSL_shutdown(ssl);
    SSL_free(ssl);
    close(fd);
}

int main(int, char** argv) {
    const int port = atoi(argv[1]);
    FILE* f = fopen(argv[2], "r");
    CHECK(f, "%s", argv[2]);
    X509* other = PEM_read_X509(f, nullptr, nullptr, nullptr);
    fclose(f);
    CHECK(other, "%s", argv[2]);
    // Two certificates, so the chain grows from the served one.
    g_real.ders = {der(other), der(other)};
    X509_free(other);

    SSL_CTX* ctx = SSL_CTX_new(TLS_client_method());
    void* const inside = reinterpret_cast<void*>(&SSL_get_session);
    for (const int version : {TLS1_2_VERSION, TLS1_3_VERSION}) {
        // More rounds than the module keeps retired objects for, so their release runs as well.
        for (int round = 0; round < 40; round++) {
            SSL* ssl = connect(ctx, port, version, nullptr);
            CHECK(leaf(ssl) != g_real.ders[0], "the server's own certificate comes first");
            ph::tls::static_openssl_connected(inside, ssl);
            CHECK(g_asked == "wanted.test:4433", "asked for %s", g_asked.c_str());
            check_real(ssl, "after the swap");
            exchange(ssl);
            check_real(ssl, "after traffic");
            if (round) {
                finish(ssl);
                continue;
            }
            // The session the app keeps for later, and a connection resumed from it.
            SSL_SESSION* session = SSL_get1_session(ssl);
            finish(ssl);
            SSL* again = connect(ctx, port, version, session);
            CHECK(SSL_session_reused(again), "not resumed");
            ph::tls::static_openssl_connected(inside, again);
            check_real(again, "resumed");
            exchange(again);
            finish(again);
            SSL_SESSION_free(session);
        }
    }
    SSL_CTX_free(ctx);
    printf("test_native_tls: %s ok\n", OpenSSL_version(OPENSSL_VERSION));
}
