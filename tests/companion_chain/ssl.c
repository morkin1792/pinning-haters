// SPDX-License-Identifier: GPL-3.0-or-later
// Stand-in for the platform's libssl.so and libcrypto.so: the functions the companion uses, with a
// "handshake" of one byte from the server. 'C': one certificate, handshake done. 'M': one certificate,
// then the server hangs up (TLS 1.2 and no client certificate). Anything else: failed before that.
#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>
#include <unistd.h>

struct ssl { int fd; int shown; };
static const uint8_t g_certificate[] = "certificate";

const void* TLS_method(void) { return g_certificate; }
void* SSL_CTX_new(const void* method) { return (void*)method; }
void SSL_CTX_free(void* ctx) { (void)ctx; }
void* SSL_new(void* ctx) { (void)ctx; return calloc(1, sizeof(struct ssl)); }
void SSL_free(void* ssl) { free(ssl); }
int SSL_set_fd(void* ssl, int fd) { ((struct ssl*)ssl)->fd = fd; return 1; }
int SSL_set_tlsext_host_name(void* ssl, const char* name) { (void)ssl; return name && *name; }
int SSL_connect(void* arg) {
    struct ssl* ssl = arg;
    char kind = 0;
    if (read(ssl->fd, &kind, 1) != 1) return -1;
    ssl->shown = kind == 'C' || kind == 'M';
    if (kind == 'C') return 1;
    char end;
    while (read(ssl->fd, &end, 1) > 0) {}  // until the server hangs up
    usleep(50000);
    (void)!write(ssl->fd, "x", 1);  // as BoringSSL does: write(), not send(), so SIGPIPE
    return -1;
}
const void* SSL_get0_peer_certificates(const void* ssl) { return ((const struct ssl*)ssl)->shown ? ssl : 0; }
size_t sk_num(const void* sk) { (void)sk; return 1; }
void* sk_value(const void* sk, size_t i) { (void)i; return (void*)sk; }
const uint8_t* CRYPTO_BUFFER_data(const void* buffer) { (void)buffer; return g_certificate; }
size_t CRYPTO_BUFFER_len(const void* buffer) { (void)buffer; return sizeof(g_certificate) - 1; }
