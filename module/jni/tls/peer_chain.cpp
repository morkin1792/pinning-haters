// SPDX-License-Identifier: GPL-3.0-or-later
// pinning-haters — Zygisk-based TLS certificate pinning bypass for Android.
// Copyright (C) 2026 morkin1792 and contributors.
//
// This program is free software: you can redistribute it and/or modify it under the terms of the
// GNU General Public License as published by the Free Software Foundation, either version 3 of the
// License, or (at your option) any later version. This program is distributed WITHOUT ANY WARRANTY;
// see <https://www.gnu.org/licenses/> for details.
#include <arpa/inet.h>
#include <errno.h>
#include <netinet/in.h>
#include <poll.h>
#include <pthread.h>
#include <string.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>

#include <map>
#include <string>
#include <vector>

#include "../got/got_hook.h"
#include "../ipc.h"
#include "../log/log.h"
#include "boringssl_table.h"
#include "chain_swap.h"
#include "openssl_table.h"
#include "peer_chain.h"
#include "tls_hooks.h"

// real_chain (opt-in per package). Every Java-visible "who is the peer" in conscrypt — the chain the
// verify callback hands to the app's TrustManager, and SSLSession.getPeerCertificates() — comes from
// one import, SSL_get0_peer_certificates in libjavacrypto.so. Its replacement returns the chain the
// real server presents for the same host name, fetched by the root companion over a direct
// connection, instead of the proxy's. The handshake itself still ends at the proxy (BoringSSL
// checks the proxy's signature internally, never through this slot), but every Java check reads the
// genuine certificates: TrustManagers and NSC pins really accept, and post-handshake comparisons
// (getPeerCertificates() digests, OkHttp's Handshake) find the real keys. No app code is patched.
namespace ph::tls {

void* orig_conscrypt_get0_peer_certificates = nullptr;

namespace {

constexpr int REPLY_TIMEOUT_MS = 8000;
constexpr int TLSEXT_NAMETYPE_host_name = 0;

constexpr int POLL_STEP_US = 2000;

// How long "no chain" counts as an answer. The companion remembers failed fetches itself and answers
// those at once, so when to try a server again is its decision and asking is cheap. A companion that
// does not answer at all is left alone for longer, because each question costs REPLY_TIMEOUT_MS.
constexpr time_t RETRY_S = 1;
constexpr time_t RETRY_UNANSWERED_S = 120;

int g_request_fd = -1;  // app → companion
uint32_t g_next_id = 1;
// The companion writes replies straight into this buffer (process_vm_writev); `id` lands last.
struct alignas(8) ReplyBuffer {
    ipc::ChainReply hdr;
    uint8_t body[ipc::CHAIN_MAX];
};
ReplyBuffer* g_reply = nullptr;
// Two locks so a slow fetch never holds up a handshake whose chain is already cached: g_lock guards
// the maps and is held only briefly; g_wire guards the channel (one request in flight, the reply
// buffer) and is held across the wait for the companion.
pthread_mutex_t g_lock = PTHREAD_MUTEX_INITIALIZER;
pthread_mutex_t g_wire = PTHREAD_MUTEX_INITIALIZER;

// "host:port" → the real chain, or nullptr when the companion had none; "-:0" → the proxy's CAs. A
// chain is never freed: every TLS stack borrows these bytes exactly as it borrows a session's own.
struct Answer {
    const RealChain* chain;
    time_t ask_again;  // without a chain: when the question may be asked again
};
std::map<std::string, Answer>* g_cache = nullptr;
// The same chain as conscrypt's STACK_OF(CRYPTO_BUFFER), built on first use with its own functions.
std::map<const RealChain*, const void*>* g_conscrypt_stacks = nullptr;

// The provider's functions, read from libjavacrypto's own import slots: the copies conscrypt itself
// calls, wherever the APEX keeps them (on API 34 libssl.so is a symlink into the sharedlibs APEX).
struct Provider {
    const char* (*get_servername)(const void* ssl, int type);
    int (*get_fd)(const void* ssl);
    void* (*buffer_new)(const uint8_t* data, size_t len, void* pool);
    void* (*sk_new_null)();
    size_t (*sk_push)(void* sk, void* p);
    void* (*sk_value)(const void* sk, size_t i);
    const uint8_t* (*buffer_data)(const void* buf);
    size_t (*buffer_len)(const void* buf);
};
Provider g_p{};
bool g_p_ok = false;
pthread_once_t g_p_once = PTHREAD_ONCE_INIT;

void* slot_value(const got::Library& lib, const char* symbol) {
    void** s = got::find_slot(lib, symbol);
    return s ? __atomic_load_n(s, __ATOMIC_ACQUIRE) : nullptr;
}

void resolve_provider() {
    got::Library lib;
    if (!got::find_library("libjavacrypto.so", &lib)) return;
    g_p.get_servername = reinterpret_cast<decltype(g_p.get_servername)>(slot_value(lib, "SSL_get_servername"));
    g_p.get_fd = reinterpret_cast<decltype(g_p.get_fd)>(slot_value(lib, "SSL_get_fd"));
    g_p.buffer_new = reinterpret_cast<decltype(g_p.buffer_new)>(slot_value(lib, "CRYPTO_BUFFER_new"));
    g_p.sk_new_null = reinterpret_cast<decltype(g_p.sk_new_null)>(slot_value(lib, "sk_new_null"));
    if (!g_p.sk_new_null) g_p.sk_new_null = reinterpret_cast<decltype(g_p.sk_new_null)>(slot_value(lib, "OPENSSL_sk_new_null"));
    g_p.sk_push = reinterpret_cast<decltype(g_p.sk_push)>(slot_value(lib, "sk_push"));
    if (!g_p.sk_push) g_p.sk_push = reinterpret_cast<decltype(g_p.sk_push)>(slot_value(lib, "OPENSSL_sk_push"));
    g_p.sk_value = reinterpret_cast<decltype(g_p.sk_value)>(slot_value(lib, "sk_value"));
    if (!g_p.sk_value) g_p.sk_value = reinterpret_cast<decltype(g_p.sk_value)>(slot_value(lib, "OPENSSL_sk_value"));
    g_p.buffer_data = reinterpret_cast<decltype(g_p.buffer_data)>(slot_value(lib, "CRYPTO_BUFFER_data"));
    g_p.buffer_len = reinterpret_cast<decltype(g_p.buffer_len)>(slot_value(lib, "CRYPTO_BUFFER_len"));
    g_p_ok = g_p.get_servername && g_p.buffer_new && g_p.sk_new_null && g_p.sk_push && g_p.sk_value &&
             g_p.buffer_data && g_p.buffer_len;
    if (!g_p_ok) PH_LOGW("[peer_chain] libjavacrypto lacks an import the chain swap needs; real_chain is off");
}

void close_channel() {
    if (g_request_fd >= 0) close(g_request_fd);
    g_request_fd = -1;
}

// Called with g_wire held, which is what keeps a message larger than PIPE_BUF in one piece. A pipe
// whose reader is gone turns write() into SIGPIPE, which would kill the app: look first, every time.
bool send_request(const ipc::ChainRequest& rq, const std::string& host, const uint8_t* blob = nullptr) {
    std::vector<uint8_t> msg(sizeof(rq) + host.size() + rq.blob_len);
    memcpy(msg.data(), &rq, sizeof(rq));
    memcpy(msg.data() + sizeof(rq), host.data(), host.size());
    if (rq.blob_len) memcpy(msg.data() + sizeof(rq) + host.size(), blob, rq.blob_len);
    for (size_t off = 0; off < msg.size();) {
        pollfd pfd{g_request_fd, POLLOUT, 0};
        if (poll(&pfd, 1, 2000) <= 0 || (pfd.revents & (POLLERR | POLLHUP | POLLNVAL))) return false;
        const ssize_t w = ::write(g_request_fd, msg.data() + off, msg.size() - off);
        if (w < 0 && errno != EAGAIN && errno != EINTR) return false;
        if (w > 0) off += static_cast<size_t>(w);
    }
    return true;
}

uint32_t reply_id() { return __atomic_load_n(&g_reply->hdr.id, __ATOMIC_ACQUIRE); }

const RealChain* parse_chain(const uint8_t* body, size_t size) {
    auto* chain = new RealChain{};
    size_t off = 0;
    while (off + 4 <= size) {
        uint32_t len;
        memcpy(&len, body + off, 4);
        off += 4;
        if (len == 0 || len > size - off) break;
        chain->ders.emplace_back(reinterpret_cast<const char*>(body + off), len);
        off += len;
    }
    if (!chain->ders.empty()) return chain;
    delete chain;
    return nullptr;
}

// Called with g_lock held.
const void* conscrypt_stack(const RealChain* chain) {
    const auto it = g_conscrypt_stacks->find(chain);
    if (it != g_conscrypt_stacks->end()) return it->second;
    void* sk = g_p.sk_new_null();
    for (const std::string& der : chain->ders) {
        void* buf = sk ? g_p.buffer_new(reinterpret_cast<const uint8_t*>(der.data()), der.size(), nullptr) : nullptr;
        if (buf) g_p.sk_push(sk, buf);
    }
    (*g_conscrypt_stacks)[chain] = sk;
    return sk;
}

// Called with g_wire held. One request in flight at a time. The companion answers in order, so a
// late reply to a request that timed out lands before the next one's and is told apart by id.
// ponytail: the wait polls every 2 ms; it happens once per host and process, so no futex.
const RealChain* fetch(uint16_t kind, const std::string& host, uint16_t port, bool* answered) {
    *answered = false;
    if (g_request_fd < 0) return nullptr;
    const ipc::ChainRequest rq{g_next_id++, static_cast<uint16_t>(host.size()), port,
                               reinterpret_cast<uint64_t>(g_reply), kind, 0, 0};
    if (!send_request(rq, host)) {
        PH_LOGW("[peer_chain] companion channel is gone; real_chain is off for this process");
        close_channel();
        return nullptr;
    }
    for (int waited = 0; reply_id() != rq.id; waited += POLL_STEP_US) {
        if (waited >= REPLY_TIMEOUT_MS * 1000) {
            PH_LOGW("[peer_chain] %s:%u: no answer from the companion in %d ms", host.c_str(), port, REPLY_TIMEOUT_MS);
            return nullptr;
        }
        usleep(POLL_STEP_US);
    }
    *answered = true;
    const uint32_t length = g_reply->hdr.length;
    if (length > ipc::CHAIN_MAX) return nullptr;
    const RealChain* chain = parse_chain(g_reply->body, length);
    if (kind == ipc::MSG_INTERCEPTION_CAS) PH_LOGD("[peer_chain] %zu proxy CAs known", chain ? chain->ders.size() : size_t{0});
    else if (chain) PH_LOGI("[peer_chain] %s:%u: real chain, %zu certificates", host.c_str(), port, chain->ders.size());
    else PH_LOGW("[peer_chain] %s:%u: the companion found no chain; the proxy's stays visible", host.c_str(), port);
    return chain;
}

// Engine sockets (the default since Android 10) run BoringSSL over memory BIOs and have no fd;
// for those the port is assumed to be 443.
uint16_t peer_port(const void* ssl) { return peer_port_of_fd(g_p.get_fd ? g_p.get_fd(ssl) : -1); }

time_t seconds() {
    timespec ts{};
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return ts.tv_sec;
}

// Called with g_lock held.
bool answer_known(const std::string& key, const RealChain** chain) {
    const auto it = g_cache->find(key);
    if (it == g_cache->end() || (!it->second.chain && seconds() >= it->second.ask_again)) return false;
    *chain = it->second.chain;
    return true;
}

// One question to the companion: asked once per process when there is a chain, now and then when not.
const RealChain* ask(uint16_t kind, const char* host, uint16_t port) {
    if (!g_cache || !host || !*host || strlen(host) > ipc::CHAIN_HOST_MAX) return nullptr;
    std::string key(host);
    key += ':';
    key += std::to_string(port);
    const RealChain* real = nullptr;
    pthread_mutex_lock(&g_lock);
    bool known = answer_known(key, &real);
    pthread_mutex_unlock(&g_lock);
    if (known) return real;
    pthread_mutex_lock(&g_wire);
    pthread_mutex_lock(&g_lock);  // another thread may have fetched it while this one queued
    known = answer_known(key, &real);
    pthread_mutex_unlock(&g_lock);
    if (!known) {
        bool answered;
        real = fetch(kind, host, port, &answered);
        pthread_mutex_lock(&g_lock);
        (*g_cache)[key] = {real, seconds() + (answered ? RETRY_S : RETRY_UNANSWERED_S)};
        pthread_mutex_unlock(&g_lock);
    }
    pthread_mutex_unlock(&g_wire);
    return real;
}

}  // namespace

uint16_t peer_port_of_fd(int fd) {
    sockaddr_storage ss{};
    socklen_t len = sizeof(ss);
    if (fd < 0 || getpeername(fd, reinterpret_cast<sockaddr*>(&ss), &len) != 0) return 443;
    if (ss.ss_family == AF_INET) return ntohs(reinterpret_cast<sockaddr_in*>(&ss)->sin_port);
    if (ss.ss_family == AF_INET6) return ntohs(reinterpret_cast<sockaddr_in6*>(&ss)->sin6_port);
    return 443;
}

void request_proxy_ca(bool keep_channel) {
    pthread_mutex_lock(&g_wire);
    bool sent = g_request_fd >= 0 && g_reply;
    uint32_t id = 0;
    if (sent) {
        id = g_next_id++;
        const ipc::ChainRequest rq{id, 1, 0, reinterpret_cast<uint64_t>(g_reply), ipc::MSG_PROXY_CA, 0, 0};
        sent = send_request(rq, "-");
    }
    bool done = false;
    for (int waited = 0; sent && waited < 6000 * 1000; waited += POLL_STEP_US) {
        if (reply_id() == id) {
            done = g_reply->hdr.length == 1;
            break;
        }
        usleep(POLL_STEP_US);
    }
    // Only the proxy CA needed the channel: close it rather than keep a pipe to root open for the
    // life of the app.
    if (!keep_channel) close_channel();
    pthread_mutex_unlock(&g_wire);
    if (done) PH_LOGI("[proxy_ca] the proxy's CA is in this app's system CA directories");
    else PH_LOGW("[proxy_ca] the proxy's CA could not be put in place (companion.log has the reason)");
}

bool channel_upload(uint16_t kind, const char* host, const uint8_t* blob, size_t blob_len) {
    const std::string name = host && *host && strlen(host) <= ipc::CHAIN_HOST_MAX ? host : "unknown";
    pthread_mutex_lock(&g_wire);
    bool ok = g_request_fd >= 0 && blob_len <= ipc::CLIENT_CERT_MAX;
    if (ok) {
        const ipc::ChainRequest rq{g_next_id++, static_cast<uint16_t>(name.size()), 0, 0, kind, 0, static_cast<uint32_t>(blob_len)};
        ok = send_request(rq, name, blob);
        if (!ok) close_channel();
    }
    pthread_mutex_unlock(&g_wire);
    return ok;
}

void real_chain_init(int request_fd, bool real_chain) {
    g_request_fd = request_fd;
    if (request_fd < 0) return;
    g_reply = new ReplyBuffer{};
    if (!real_chain) return;
    g_cache = new std::map<std::string, Answer>();
    g_conscrypt_stacks = new std::map<const RealChain*, const void*>();
    boringssl_table::set_session_cache_hook(&static_session_cache_objects);
    openssl_table::set_connected_hook(&static_openssl_connected);
}

const RealChain* real_chain_for(const char* host, uint16_t port) { return ask(ipc::MSG_CHAIN, host, port); }

const RealChain* interception_cas() { return ask(ipc::MSG_INTERCEPTION_CAS, "-", 0); }

const void* conscrypt_get0_peer_certificates(const void* ssl) {
    auto orig = reinterpret_cast<const void* (*)(const void*)>(orig_conscrypt_get0_peer_certificates);
    const void* served = orig(ssl);
    if (!served || !g_cache) return served;
    pthread_once(&g_p_once, resolve_provider);
    if (!g_p_ok) return served;
    const char* host = g_p.get_servername(ssl, TLSEXT_NAMETYPE_host_name);
    char address[INET_ADDRSTRLEN];
    if (!host) {
        // No name in the handshake: the app connected to a bare address. An engine has no socket to
        // ask, but the proxy's leaf lists the address, alone or among those of the real certificate.
        const void* leaf = g_p.sk_value(served, 0);
        if (leaf && chain_swap::leaf_ipv4(g_p.buffer_data(leaf), g_p.buffer_len(leaf), address, sizeof(address)))
            host = address;
    }
    const RealChain* chain = real_chain_for(host, peer_port(ssl));
    if (!chain) return served;
    pthread_mutex_lock(&g_lock);
    const void* real = conscrypt_stack(chain);
    pthread_mutex_unlock(&g_lock);
    return real ? real : served;
}

}  // namespace ph::tls
