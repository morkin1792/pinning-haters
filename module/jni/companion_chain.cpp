// SPDX-License-Identifier: GPL-3.0-or-later
// pinning-haters — Zygisk-based TLS certificate pinning bypass for Android.
// Copyright (C) 2026 morkin1792 and contributors.
//
// This program is free software: you can redistribute it and/or modify it under the terms of the
// GNU General Public License as published by the Free Software Foundation, either version 3 of the
// License, or (at your option) any later version. This program is distributed WITHOUT ANY WARRANTY;
// see <https://www.gnu.org/licenses/> for details.
#include "companion_chain.h"

#include <ctype.h>
#include <dlfcn.h>
#include <fcntl.h>
#include <netdb.h>
#include <poll.h>
#include <pthread.h>
#include <stddef.h>
#include <stdio.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/time.h>
#include <sys/uio.h>
#include <time.h>
#include <unistd.h>

#include <iterator>
#include <map>
#include <string>
#include <utility>
#include <vector>

#include "companion.h"
#include "config/config.h"
#include "ipc.h"

// The companion runs as root outside the app's uid, so the per-package redirect does not apply to
// it: a connection from here reaches the real server. It completes a TLS handshake with the
// platform BoringSSL (verification off: only the presented chain is wanted), and returns that chain.
// Results are cached for the life of the companion process, which outlives app launches.
namespace ph::chain {

namespace {

constexpr int NET_TIMEOUT_S = 4;
// A fetch that failed is not repeated for this long, and after a run of failures nothing is fetched
// for a while: real_chain is on by default, and on a network where the phone reaches no server every
// first connection would otherwise wait for a timeout.
constexpr time_t FAILURE_TTL_S = 120;
constexpr int FAILURES_BEFORE_PAUSE = 3;
constexpr time_t CACHE_TTL_S = 3600;  // ponytail: certificates rotate; an hour bounds a stale chain

struct Ssl {
    const void* (*TLS_method)();
    void* (*SSL_CTX_new)(const void*);
    void (*SSL_CTX_free)(void*);
    void* (*SSL_new)(void*);
    void (*SSL_free)(void*);
    int (*SSL_set_fd)(void*, int);
    int (*SSL_set_tlsext_host_name)(void*, const char*);
    int (*SSL_connect)(void*);
    const void* (*SSL_get0_peer_certificates)(const void*);
    size_t (*sk_num)(const void*);
    void* (*sk_value)(const void*, size_t);
    const uint8_t* (*CRYPTO_BUFFER_data)(const void*);
    size_t (*CRYPTO_BUFFER_len)(const void*);
};
Ssl g_ssl{};
bool g_ssl_ok = false;
pthread_once_t g_ssl_once = PTHREAD_ONCE_INIT;

void* sym(void* h1, void* h2, const char* a, const char* b = nullptr) {
    for (void* h : {h1, h2}) {
        if (!h) continue;
        if (void* p = dlsym(h, a)) return p;
        if (b)
            if (void* p = dlsym(h, b)) return p;
    }
    return nullptr;
}

void load_ssl() {
    void* ssl = dlopen("libssl.so", RTLD_NOW | RTLD_LOCAL);
    void* crypto = dlopen("libcrypto.so", RTLD_NOW | RTLD_LOCAL);
    if (!ssl || !crypto) {
        note("real_chain: cannot load the platform BoringSSL (%s)", dlerror());
        return;
    }
#define LOAD(name, ...) g_ssl.name = reinterpret_cast<decltype(g_ssl.name)>(sym(ssl, crypto, #name, ##__VA_ARGS__))
    LOAD(TLS_method);
    LOAD(SSL_CTX_new);
    LOAD(SSL_CTX_free);
    LOAD(SSL_new);
    LOAD(SSL_free);
    LOAD(SSL_set_fd);
    LOAD(SSL_set_tlsext_host_name);
    LOAD(SSL_connect);
    LOAD(SSL_get0_peer_certificates);
    LOAD(sk_num, "OPENSSL_sk_num");
    LOAD(sk_value, "OPENSSL_sk_value");
    LOAD(CRYPTO_BUFFER_data);
    LOAD(CRYPTO_BUFFER_len);
#undef LOAD
    const void* const* fns = reinterpret_cast<const void* const*>(&g_ssl);
    g_ssl_ok = true;
    for (size_t i = 0; i < sizeof(g_ssl) / sizeof(void*); i++) g_ssl_ok = g_ssl_ok && fns[i];
    if (!g_ssl_ok) note("real_chain: the platform BoringSSL lacks a function the fetch needs");
}

bool valid_host(const std::string& h) {
    if (h.empty() || h.size() > ipc::CHAIN_HOST_MAX) return false;
    for (char c : h)
        if (!(isalnum(static_cast<unsigned char>(c)) || c == '.' || c == '-' || c == '_')) return false;
    return true;
}

int connect_to(const std::string& host, uint16_t port, bool numeric = false) {
    addrinfo hints{};
    if (numeric) hints.ai_flags = AI_NUMERICHOST;
    hints.ai_family = AF_UNSPEC;
    hints.ai_socktype = SOCK_STREAM;
    addrinfo* res = nullptr;
    char service[8];
    snprintf(service, sizeof(service), "%u", port);
    if (const int rc = getaddrinfo(host.c_str(), service, &hints, &res); rc != 0) {
        note("real_chain: %s: name lookup failed (%s)", host.c_str(), gai_strerror(rc));
        return -1;
    }
    int fd = -1;
    for (addrinfo* a = res; a && fd < 0; a = a->ai_next) {
        fd = socket(a->ai_family, a->ai_socktype | SOCK_CLOEXEC | SOCK_NONBLOCK, a->ai_protocol);
        if (fd < 0) continue;
        if (connect(fd, a->ai_addr, a->ai_addrlen) != 0 && errno != EINPROGRESS) {
            close(fd);
            fd = -1;
            continue;
        }
        pollfd pfd{fd, POLLOUT, 0};
        int err = 0;
        socklen_t len = sizeof(err);
        if (poll(&pfd, 1, NET_TIMEOUT_S * 1000) <= 0 || getsockopt(fd, SOL_SOCKET, SO_ERROR, &err, &len) != 0 || err) {
            close(fd);
            fd = -1;
        }
    }
    freeaddrinfo(res);
    if (fd < 0) {
        note("real_chain: %s:%u: no address accepted a connection", host.c_str(), port);
        return -1;
    }
    fcntl(fd, F_SETFL, fcntl(fd, F_GETFL) & ~O_NONBLOCK);
    timeval tv{NET_TIMEOUT_S, 0};
    setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));
    return fd;
}

// A TCP connection to host:port through an HTTP proxy: CONNECT, then the socket is the tunnel.
int connect_through(const std::string& proxy, const std::string& host, uint16_t port) {
    const size_t colon = proxy.rfind(':');
    const int fd = connect_to(proxy.substr(0, colon), static_cast<uint16_t>(atoi(proxy.c_str() + colon + 1)), true);
    if (fd < 0) return -1;
    const std::string target = host + ":" + std::to_string(port);
    const std::string request = "CONNECT " + target + " HTTP/1.1\r\nHost: " + target + "\r\n\r\n";
    std::string reply;
    char c;
    // The reply is read a byte at a time so nothing of the tunnel's own data is consumed.
    if (write_all(fd, request.data(), request.size()))
        while (reply.size() < 4096 && reply.find("\r\n\r\n") == std::string::npos && read(fd, &c, 1) == 1) reply += c;
    if (reply.compare(0, 9, "HTTP/1.1 ") != 0 && reply.compare(0, 9, "HTTP/1.0 ") != 0) reply.clear();
    if (reply.size() < 12 || reply.compare(9, 3, "200") != 0 || reply.find("\r\n\r\n") == std::string::npos) {
        note("real_chain: proxy %s refused CONNECT %s (%s)", proxy.c_str(), target.c_str(),
             reply.empty() ? "no HTTP answer" : reply.substr(0, reply.find('\r')).c_str());
        close(fd);
        return -1;
    }
    return fd;
}

// [uint32 len][der]... leaf first, or empty when the server could not be reached.
std::vector<uint8_t> fetch_chain(const std::string& host, uint16_t port, const std::string& proxy) {
    std::vector<uint8_t> out;
    pthread_once(&g_ssl_once, load_ssl);
    if (!g_ssl_ok) return out;
    const int fd = proxy.empty() ? connect_to(host, port) : connect_through(proxy, host, port);
    if (fd < 0) return out;
    void* ctx = g_ssl.SSL_CTX_new(g_ssl.TLS_method());
    void* ssl = ctx ? g_ssl.SSL_new(ctx) : nullptr;
    // BoringSSL's client default is SSL_VERIFY_NONE: the handshake completes whatever is presented.
    if (ssl && g_ssl.SSL_set_tlsext_host_name(ssl, host.c_str()) == 1 && g_ssl.SSL_set_fd(ssl, fd) == 1 &&
        g_ssl.SSL_connect(ssl) == 1) {
        if (const void* sk = g_ssl.SSL_get0_peer_certificates(ssl)) {
            for (size_t i = 0, n = g_ssl.sk_num(sk); i < n; i++) {
                const void* buf = g_ssl.sk_value(sk, i);
                const uint32_t len = static_cast<uint32_t>(g_ssl.CRYPTO_BUFFER_len(buf));
                if (out.size() + 4 + len > ipc::CHAIN_MAX) break;
                const uint8_t* der = g_ssl.CRYPTO_BUFFER_data(buf);
                out.insert(out.end(), reinterpret_cast<const uint8_t*>(&len), reinterpret_cast<const uint8_t*>(&len) + 4);
                out.insert(out.end(), der, der + len);
            }
        }
    }
    if (out.empty()) note("real_chain: %s:%u: TLS handshake failed or no chain presented", host.c_str(), port);
    if (ssl) g_ssl.SSL_free(ssl);
    if (ctx) g_ssl.SSL_CTX_free(ctx);
    close(fd);
    return out;
}

struct Cached {
    time_t at;
    std::vector<uint8_t> chain;
};
pthread_mutex_t g_cache_lock = PTHREAD_MUTEX_INITIALIZER;
std::map<std::string, Cached> g_cache;  // "host:port" → chain; an empty chain is a remembered failure
int g_failures = 0;                     // consecutive failed fetches, any host
time_t g_paused_until = 0;
std::string g_last_proxy;               // a changed proxy setting forgets the failures

std::vector<uint8_t> chain_for(const std::string& host, uint16_t port, const std::string& proxy) {
    const std::string key = host + ":" + std::to_string(port);
    const time_t now = time(nullptr);
    pthread_mutex_lock(&g_cache_lock);
    if (proxy != g_last_proxy) {
        g_last_proxy = proxy;
        g_failures = 0;
        g_paused_until = 0;
        for (auto it = g_cache.begin(); it != g_cache.end();) it = it->second.chain.empty() ? g_cache.erase(it) : std::next(it);
    }
    const auto it = g_cache.find(key);
    const bool fresh = it != g_cache.end() && now - it->second.at < (it->second.chain.empty() ? FAILURE_TTL_S : CACHE_TTL_S);
    if (fresh || now < g_paused_until) {
        std::vector<uint8_t> hit = fresh ? it->second.chain : std::vector<uint8_t>{};
        pthread_mutex_unlock(&g_cache_lock);
        return hit;
    }
    pthread_mutex_unlock(&g_cache_lock);
    std::vector<uint8_t> chain = fetch_chain(host, port, proxy);
    pthread_mutex_lock(&g_cache_lock);
    g_cache[key] = {now, chain};
    if (!chain.empty()) {
        g_failures = 0;
    } else if (++g_failures >= FAILURES_BEFORE_PAUSE) {
        g_failures = 0;
        g_paused_until = now + FAILURE_TTL_S;
        note("real_chain: %d fetches in a row failed; not fetching for %ld s (does the phone reach the internet? see real_chain_proxy)",
             FAILURES_BEFORE_PAUSE, static_cast<long>(FAILURE_TTL_S));
    }
    pthread_mutex_unlock(&g_cache_lock);
    return chain;
}

struct Channel {
    int request;
    pid_t pid;
    uid_t uid;
    std::string package;
    std::string proxy;
};

std::string base64(const uint8_t* p, size_t n) {
    static const char tbl[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    std::string out;
    for (size_t i = 0; i < n; i += 3) {
        const uint32_t v = (p[i] << 16) | (i + 1 < n ? p[i + 1] << 8 : 0) | (i + 2 < n ? p[i + 2] : 0);
        out += tbl[v >> 18];
        out += tbl[(v >> 12) & 63];
        out += i + 1 < n ? tbl[(v >> 6) & 63] : '=';
        out += i + 2 < n ? tbl[v & 63] : '=';
        if ((i / 3 + 1) % 16 == 0) out += '\n';
    }
    if (out.empty() || out.back() != '\n') out += '\n';
    return out;
}

// export_client_cert: the key and chain the app presented, as one PEM file readable by root only.
// The name carries the host and a hash of the leaf, so the same certificate is written once.
void save_client_cert(const std::string& package, const std::string& host, const std::vector<uint8_t>& blob) {
    std::vector<std::pair<const uint8_t*, uint32_t>> parts;  // key, then certificates
    for (size_t off = 0; off + 4 <= blob.size();) {
        uint32_t len;
        memcpy(&len, blob.data() + off, 4);
        off += 4;
        if (len > blob.size() - off) break;
        parts.emplace_back(blob.data() + off, len);
        off += len;
    }
    if (parts.size() < 2 || parts[0].second == 0 || parts[1].second == 0) return;
    uint32_t hash = 2166136261u;  // FNV-1a over the leaf: a file name, not a security property
    for (uint32_t i = 0; i < parts[1].second; i++) hash = (hash ^ parts[1].first[i]) * 16777619u;
    const std::string dir = std::string(config::DIR) + "/client_certs";
    mkdir(config::DIR, 0700);
    mkdir(dir.c_str(), 0700);
    mkdir((dir + "/" + package).c_str(), 0700);
    char name[400];
    snprintf(name, sizeof(name), "%s/%s/%s-%08x.pem", dir.c_str(), package.c_str(), valid_host(host) ? host.c_str() : "unknown", hash);
    const int fd = open(name, O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC, 0600);
    if (fd < 0) return;  // already saved, or not writable
    std::string pem = "-----BEGIN PRIVATE KEY-----\n" + base64(parts[0].first, parts[0].second) + "-----END PRIVATE KEY-----\n";
    for (size_t i = 1; i < parts.size(); i++)
        pem += "-----BEGIN CERTIFICATE-----\n" + base64(parts[i].first, parts[i].second) + "-----END CERTIFICATE-----\n";
    write_all(fd, pem.data(), pem.size());
    close(fd);
    note("client certificate of %s for %s saved to %s", package.c_str(), host.c_str(), name);
}

// The pid came from SO_PEERCRED while the process was still a zygote child; by the first request it
// runs as the app's uid. A pid that no longer does (the app died and the number was reused) gets
// nothing written into it.
bool still_the_app(pid_t pid, uid_t uid) {
    char path[32], line[128];
    snprintf(path, sizeof(path), "/proc/%d/status", pid);
    FILE* f = fopen(path, "re");
    if (!f) return false;
    bool ok = false;
    while (fgets(line, sizeof(line), f)) {
        unsigned real;
        if (sscanf(line, "Uid: %u", &real) == 1) {
            ok = real == uid;
            break;
        }
    }
    fclose(f);
    return ok;
}

bool write_remote(pid_t pid, uint64_t addr, const void* data, size_t len) {
    iovec local{const_cast<void*>(data), len};
    iovec remote{reinterpret_cast<void*>(addr), len};
    return process_vm_writev(pid, &local, 1, &remote, 1, 0) == static_cast<ssize_t>(len);
}

void* serve_thread(void* arg) {
    const Channel ch = *static_cast<Channel*>(arg);
    delete static_cast<Channel*>(arg);
    ipc::ChainRequest rq;
    // Ends when the app process exits (EOF on the request pipe) or breaks the protocol.
    while (read_all(ch.request, &rq, sizeof(rq))) {
        if (rq.host_len == 0 || rq.host_len > ipc::CHAIN_HOST_MAX || rq.blob_len > ipc::CLIENT_CERT_MAX) break;
        std::string host(rq.host_len, '\0');
        if (!read_all(ch.request, host.data(), rq.host_len)) break;
        if (rq.kind == ipc::MSG_CLIENT_CERT) {
            std::vector<uint8_t> blob(rq.blob_len);
            if (rq.blob_len && !read_all(ch.request, blob.data(), rq.blob_len)) break;
            save_client_cert(ch.package, host, blob);
            continue;
        }
        if (rq.kind != ipc::MSG_CHAIN || rq.blob_len || !rq.reply_addr) break;
        std::vector<uint8_t> chain = valid_host(host) && rq.port ? chain_for(host, rq.port, ch.proxy) : std::vector<uint8_t>{};
        if (!still_the_app(ch.pid, ch.uid)) break;
        // length and body, then the id the app is polling for.
        std::vector<uint8_t> msg(sizeof(uint32_t) + chain.size());
        const uint32_t length = static_cast<uint32_t>(chain.size());
        memcpy(msg.data(), &length, sizeof(length));
        if (!chain.empty()) memcpy(msg.data() + sizeof(length), chain.data(), chain.size());
        if (!write_remote(ch.pid, rq.reply_addr + offsetof(ipc::ChainReply, length), msg.data(), msg.size()) ||
            !write_remote(ch.pid, rq.reply_addr + offsetof(ipc::ChainReply, id), &rq.id, sizeof(rq.id)))
            break;
    }
    close(ch.request);
    return nullptr;
}

}  // namespace

void serve(int request_fd, int pid, unsigned uid, const char* package, const char* proxy) {
    pthread_t t;
    pthread_attr_t attr;
    pthread_attr_init(&attr);
    pthread_attr_setdetachstate(&attr, PTHREAD_CREATE_DETACHED);
    auto* ch = new Channel{request_fd, static_cast<pid_t>(pid), static_cast<uid_t>(uid), package, proxy};
    if (pthread_create(&t, &attr, serve_thread, ch) != 0) {
        delete ch;
        close(request_fd);
    }
    pthread_attr_destroy(&attr);
}

}  // namespace ph::chain
