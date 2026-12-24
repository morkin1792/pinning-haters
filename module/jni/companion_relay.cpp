// SPDX-License-Identifier: GPL-3.0-or-later
// pinning-haters — Zygisk-based TLS certificate pinning bypass for Android.
// Copyright (C) 2026 morkin1792 and contributors.
//
// This program is free software: you can redistribute it and/or modify it under the terms of the
// GNU General Public License as published by the Free Software Foundation, either version 3 of the
// License, or (at your option) any later version. This program is distributed WITHOUT ANY WARRANTY;
// see <https://www.gnu.org/licenses/> for details.
#include "companion_relay.h"

#include <arpa/inet.h>
#include <errno.h>
#include <linux/netfilter_ipv4.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <poll.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>

#include <atomic>
#include <map>
#include <memory>

#include "companion.h"
#include "companion_net.h"
#include "ipc.h"

// Why not send the app straight to the proxy, as the rule alone can: a proxy that receives a bare TLS
// connection must guess the destination from the SNI, cannot serve one without it, and Burp then
// also refuses clients that offer only HTTP/2 (gRPC). After a CONNECT it has none of these problems,
// and proxies without a transparent mode work too.
namespace ph::relay {

namespace {

constexpr size_t FIRST_MAX = 5 + 16384 + 256;  // one whole TLS record
constexpr size_t BUFFER = 16 * 1024;           // per direction
constexpr int MAX_CONNECTIONS = 1024;          // per app; each costs the companion one thread
constexpr int HALF_CLOSED_MS = 60 * 1000;
constexpr long CONNECT_MS = 15 * 1000;
constexpr int ETHERNET_MSS = 1460;
// What a client still sends after its ClientHello when it then gives up: its Finished, or an alert.
constexpr uint64_t HANDSHAKE_ONLY_MAX = 250;

struct Listener {
    ~Listener() {
        if (fd >= 0) close(fd);
    }
    int fd = -1;
    in_addr addr{};
    std::string endpoint, package, proxy;
    std::atomic<Log> log{Log::OFF};
    OnTls on_tls = nullptr;
    std::atomic<int> open{0};
};

struct Accepted {
    std::shared_ptr<Listener> listener;
    int client;
};

std::map<uid_t, std::shared_ptr<Listener>> g_listeners;

struct Direction {
    int from, to;
    uint8_t buf[BUFFER];
    size_t off = 0, len = 0;
    uint64_t total = 0;
    bool eof = false;   // nothing more to read from `from`
    bool done = false;  // and all of it delivered to `to`
};

bool would_block() { return errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR; }

enum class Step { OK, READ_FAILED, WRITE_FAILED };

// One step without blocking.
Step advance(Direction* d, bool readable) {
    if (readable && !d->eof && d->len == 0) {
        const ssize_t r = recv(d->from, d->buf, sizeof(d->buf), MSG_DONTWAIT);
        if (r < 0 && !would_block()) return Step::READ_FAILED;
        if (r == 0) d->eof = true;
        if (r > 0) {
            d->off = 0;
            d->len = static_cast<size_t>(r);
            d->total += static_cast<uint64_t>(r);
        }
    }
    if (d->len) {
        const ssize_t w = send(d->to, d->buf + d->off, d->len, MSG_DONTWAIT | MSG_NOSIGNAL);
        if (w < 0 && !would_block()) return Step::WRITE_FAILED;
        if (w > 0) {
            d->off += static_cast<size_t>(w);
            d->len -= static_cast<size_t>(w);
        }
    }
    if (d->eof && d->len == 0 && !d->done) {
        shutdown(d->to, SHUT_WR);
        d->done = true;
    }
    return Step::OK;
}

// Copies both ways until both sides are done. Returns who ended it first.
enum class Side { NONE, APP, PROXY };
Side pump(Direction* up, Direction* down) {
    Side ended = Side::NONE;
    while (!up->done || !down->done) {
        pollfd p[2] = {{up->from, 0, 0}, {down->from, 0, 0}};
        if (!up->eof && up->len == 0) p[0].events |= POLLIN;
        if (down->len) p[0].events |= POLLOUT;
        if (!down->eof && down->len == 0) p[1].events |= POLLIN;
        if (up->len) p[1].events |= POLLOUT;
        for (pollfd& f : p)
            if (!f.events) f.fd = -1;  // poll reports a hang-up unasked; nothing left to do on it here
        const int n = poll(p, 2, up->done || down->done ? HALF_CLOSED_MS : -1);
        if (n < 0 && errno == EINTR) continue;
        if (n <= 0) break;
        const Step u = advance(up, p[0].revents & ~POLLOUT), d = advance(down, p[1].revents & ~POLLOUT);
        if (ended == Side::NONE) {
            if (up->eof || u == Step::READ_FAILED || d == Step::WRITE_FAILED) ended = Side::APP;
            else if (down->eof || d == Step::READ_FAILED || u == Step::WRITE_FAILED) ended = Side::PROXY;
        }
        if (u != Step::OK || d != Step::OK) break;
    }
    return ended;
}

// Small writes leave at once, and a peer that vanished is noticed in about two minutes.
void tune(int fd) {
    const int on = 1, idle = 60, interval = 15, count = 4;
    setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &on, sizeof(on));
    setsockopt(fd, SOL_SOCKET, SO_KEEPALIVE, &on, sizeof(on));
    setsockopt(fd, IPPROTO_TCP, TCP_KEEPIDLE, &idle, sizeof(idle));
    setsockopt(fd, IPPROTO_TCP, TCP_KEEPINTVL, &interval, sizeof(interval));
    setsockopt(fd, IPPROTO_TCP, TCP_KEEPCNT, &count, sizeof(count));
}

// The first bytes the app sends: a whole TLS record when it is TLS, one read otherwise. 0 when the app
// closed without sending any.
size_t read_first(int client, uint8_t* buf, size_t cap) {
    size_t n = 0, want = 1;
    while (n < want) {
        const ssize_t r = recv(client, buf + n, (n && want <= cap ? want : cap) - n, 0);
        if (r < 0 && errno == EINTR) continue;
        if (r <= 0) break;
        n += static_cast<size_t>(r);
        if (buf[0] != 0x16) break;
        want = n < 5 ? 5 : 5 + (buf[3] << 8 | buf[4]);
        if (want > cap) break;
    }
    return n;
}

void* serve(void* arg) {
    std::unique_ptr<Accepted> a(static_cast<Accepted*>(arg));
    Listener& l = *a->listener;
    sockaddr_in dst{};
    socklen_t len = sizeof(dst);
    char ip[INET_ADDRSTRLEN];
    // The kernel's record of where the connection was going before the firewall rule changed it.
    if (getsockopt(a->client, SOL_IP, SO_ORIGINAL_DST, &dst, &len) == 0 && dst.sin_addr.s_addr != l.addr.s_addr &&
        inet_ntop(AF_INET, &dst.sin_addr, ip, sizeof(ip)))
        tunnel(a->client, ip, ntohs(dst.sin_port), l.package, l.proxy, l.log, l.on_tls);
    else
        close(a->client);  // someone connected to the relay itself
    l.open--;
    return nullptr;
}

bool spawn(void* (*fn)(void*), void* arg) {
    pthread_t t;
    pthread_attr_t attr;
    pthread_attr_init(&attr);
    pthread_attr_setdetachstate(&attr, PTHREAD_CREATE_DETACHED);
    pthread_attr_setstacksize(&attr, 256 * 1024);
    const bool ok = pthread_create(&t, &attr, fn, arg) == 0;
    pthread_attr_destroy(&attr);
    return ok;
}

void* accept_loop(void* arg) {
    std::unique_ptr<std::shared_ptr<Listener>> held(static_cast<std::shared_ptr<Listener>*>(arg));
    Listener& l = **held;
    for (;;) {
        const int client = accept4(l.fd, nullptr, nullptr, SOCK_CLOEXEC);
        if (client < 0) {
            if (errno == EINTR || errno == ECONNABORTED) continue;
            if (errno != EMFILE && errno != ENFILE && errno != ENOBUFS && errno != ENOMEM) break;  // stop() shut it down
            usleep(100 * 1000);
            continue;
        }
        if (l.open >= MAX_CONNECTIONS) {
            close(client);
            continue;
        }
        l.open++;
        auto* a = new Accepted{*held, client};
        if (!spawn(serve, a)) {
            delete a;
            close(client);
            l.open--;
        }
    }
    return nullptr;
}

}  // namespace

bool client_hello(const uint8_t* p, size_t n, std::string* sni, std::string* alpn) {
    // Record header (5), handshake header (4), version (2), random (32), then the session id.
    if (n < 44 || p[0] != 0x16 || p[5] != 1) return false;
    const uint8_t* const end = p + n;
    const auto u16 = [](const uint8_t* q) { return static_cast<size_t>(q[0] << 8 | q[1]); };
    p += 43;
    const auto skip = [&](size_t length_bytes) {  // a field with a one or two byte length in front
        if (static_cast<size_t>(end - p) < length_bytes) return false;
        const size_t len = length_bytes == 1 ? p[0] : u16(p);
        p += length_bytes;
        if (static_cast<size_t>(end - p) < len) return false;
        p += len;
        return true;
    };
    if (!skip(1) || !skip(2) || !skip(1)) return false;  // session id, cipher suites, compression
    if (end - p < 2) return true;                        // no extensions
    p += 2;
    while (end - p >= 4) {
        const size_t type = u16(p), len = u16(p + 2);
        p += 4;
        if (static_cast<size_t>(end - p) < len) return false;
        if (type == 0 && len > 5 && p[2] == 0 && u16(p + 3) <= len - 5) {
            sni->assign(reinterpret_cast<const char*>(p + 5), u16(p + 3));
        } else if (type == 16 && len > 2) {
            for (size_t i = 2; i < len && i + 1 + p[i] <= len; i += 1 + p[i]) {
                if (!alpn->empty()) *alpn += ',';
                alpn->append(reinterpret_cast<const char*>(p + i + 1), p[i]);
            }
        }
        p += len;
    }
    return true;
}

std::string http_host(const uint8_t* p, size_t n) {
    const std::string text(reinterpret_cast<const char*>(p), n);
    for (size_t at = text.find("\r\n"); at != std::string::npos; at = text.find("\r\n", at)) {
        at += 2;
        if (strncasecmp(text.c_str() + at, "host:", 5) != 0) continue;
        const size_t from = text.find_first_not_of(' ', at + 5);
        const size_t to = text.find_first_of(":\r ", from);
        if (from == std::string::npos || to == std::string::npos) return "";
        return text.substr(from, to - from);
    }
    return "";
}

void tunnel(int client, const std::string& ip, uint16_t port, const std::string& package, const std::string& proxy, Log log,
            OnTls on_tls) {
    const time_t started = time(nullptr);
    const std::unique_ptr<uint8_t[]> first(new uint8_t[FIRST_MAX]);
    const size_t n = read_first(client, first.get(), FIRST_MAX);
    if (n == 0) {  // a connection opened ahead of need, or a reachability check
        close(client);
        return;
    }
    const bool tls = first[0] == 0x16;
    std::string name, alpn;
    if (tls) client_hello(first.get(), n, &name, &alpn);
    else name = http_host(first.get(), n);
    // The name goes into the CONNECT line and the log, and the app chose it.
    if (!net::valid_host(name)) name = ip;
    for (char& c : alpn)
        if (c < 0x21 || c > 0x7e) c = '?';
    char where[400];
    snprintf(where, sizeof(where), "relay: %s: %s:%u (%s, %s%s%.60s)", package.c_str(), name.c_str(), port,
             name == ip ? "no host name" : ip.c_str(), tls ? "tls" : "plain", alpn.empty() ? "" : " ", alpn.c_str());

    if (on_tls && tls && name != ip) on_tls(package, name, port);
    std::string error;
    int status = 0;
    int server = net::connect_through(proxy, name, port, net::deadline_in(CONNECT_MS), &error, &status);
    if (server < 0 && log != Log::OFF) note("%s: %s", where, error.c_str());
    // A listener that only understands redirected traffic does not know CONNECT; give it that.
    if (server < 0 && status >= 0) server = net::connect_proxy(proxy, net::deadline_in(CONNECT_MS), &error);
    if (server < 0) {
        close(client);
        return;
    }
    tune(client);
    tune(server);
    uint64_t sent = 0, received = 0;
    bool by_app = false;
    if (write_all(server, first.get(), n)) {
        const std::unique_ptr<Direction> up(new Direction{client, server, {}}), down(new Direction{server, client, {}});
        by_app = pump(up.get(), down.get()) == Side::APP;
        sent = up->total;
        received = down->total;
    }
    close(client);
    close(server);
    const char* verdict = "";
    if (received == 0) verdict = ": the proxy sent nothing back";
    else if (tls && by_app && sent == 0) verdict = ": the app left before the handshake was finished (certificate refused, or a slow proxy)";
    else if (tls && by_app && sent <= HANDSHAKE_ONLY_MAX) verdict = ": the app left after the handshake without a request (certificate refused, or a spare connection)";
    if (log == Log::ALL || (log == Log::FAILURES && *verdict))
        note("%s: up %llu, down %llu, %lds, closed by the %s%s", where, static_cast<unsigned long long>(n + sent),
             static_cast<unsigned long long>(received), static_cast<long>(time(nullptr) - started), by_app ? "app" : "proxy", verdict);
}

std::string start(uid_t uid, const std::string& package, const std::string& proxy, Log log, OnTls on_tls) {
    if (const auto it = g_listeners.find(uid); it != g_listeners.end()) {
        if (it->second->proxy == proxy) {
            it->second->log = log;
            return it->second->endpoint;
        }
        stop(uid);
    }
    const int fd = socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0);
    if (fd < 0) return "";
    // Two things would tell an app that its server is on this phone. A listener on 127.0.0.1 is found
    // by trying every port; the whole of 127.0.0.0/8 is this phone, and an address picked at random in
    // it is not. And loopback's segment size, 65483, shows in TCP_MAXSEG; announce Ethernet's.
    sockaddr_in a{};
    socklen_t len = sizeof(a);
    a.sin_family = AF_INET;
    const uint32_t r = arc4random();
    a.sin_addr.s_addr = htonl(127u << 24 | (1 + (r >> 16) % 254) << 16 | (r >> 8 & 255) << 8 | (1 + (r & 255) % 254));
    char ip[INET_ADDRSTRLEN];
    setsockopt(fd, IPPROTO_TCP, TCP_MAXSEG, &ETHERNET_MSS, sizeof(ETHERNET_MSS));
    if (bind(fd, reinterpret_cast<sockaddr*>(&a), sizeof(a)) != 0 || listen(fd, 128) != 0 ||
        getsockname(fd, reinterpret_cast<sockaddr*>(&a), &len) != 0 || !inet_ntop(AF_INET, &a.sin_addr, ip, sizeof(ip))) {
        close(fd);
        return "";
    }
    auto l = std::make_shared<Listener>();
    l->fd = fd;
    l->addr = a.sin_addr;
    l->endpoint = std::string(ip) + ":" + std::to_string(ntohs(a.sin_port));
    l->package = package;
    l->proxy = proxy;
    l->log = log;
    l->on_tls = on_tls;
    auto* arg = new std::shared_ptr<Listener>(l);
    if (!spawn(accept_loop, arg)) {
        delete arg;
        close(fd);
        return "";
    }
    g_listeners[uid] = l;
    return l->endpoint;
}

void stop(uid_t uid) {
    const auto it = g_listeners.find(uid);
    if (it == g_listeners.end()) return;
    shutdown(it->second->fd, SHUT_RDWR);  // ends accept_loop
    g_listeners.erase(it);
}

}  // namespace ph::relay
