// SPDX-License-Identifier: GPL-3.0-or-later
// pinning-haters — Zygisk-based TLS certificate pinning bypass for Android.
// Copyright (C) 2026 morkin1792 and contributors.
//
// This program is free software: you can redistribute it and/or modify it under the terms of the
// GNU General Public License as published by the Free Software Foundation, either version 3 of the
// License, or (at your option) any later version. This program is distributed WITHOUT ANY WARRANTY;
// see <https://www.gnu.org/licenses/> for details.
#include "companion_net.h"

#include <arpa/inet.h>
#include <ctype.h>
#include <errno.h>
#include <fcntl.h>
#include <netdb.h>
#include <netinet/in.h>
#include <poll.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <time.h>
#include <unistd.h>

#include "ipc.h"

namespace ph::net {

namespace {

constexpr int NET_TIMEOUT_S = 4;

// The kernel takes the unspecified address (0.0.0.0, ::) for loopback when it connects.
bool is_loopback(const sockaddr* sa) {
    const auto v4 = [](uint8_t first) { return first == 127 || first == 0; };
    if (sa->sa_family == AF_INET)
        return v4(static_cast<uint8_t>(ntohl(reinterpret_cast<const sockaddr_in*>(sa)->sin_addr.s_addr) >> 24));
    if (sa->sa_family == AF_INET6) {
        const in6_addr& a = reinterpret_cast<const sockaddr_in6*>(sa)->sin6_addr;
        return IN6_IS_ADDR_LOOPBACK(&a) || IN6_IS_ADDR_UNSPECIFIED(&a) ||
               (IN6_IS_ADDR_V4MAPPED(&a) && v4(a.s6_addr[12]));
    }
    return false;
}

long now_ms() {
    timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return ts.tv_sec * 1000L + ts.tv_nsec / 1000000L;
}

// Milliseconds left until `deadline`, never below 1.
long remaining_ms(long deadline) {
    const long left = deadline - now_ms();
    return left > 1 ? left : 1;
}

}  // namespace

bool valid_host(const std::string& h) {
    if (h.empty() || h.size() > ipc::CHAIN_HOST_MAX) return false;
    for (char c : h)
        if (!(isalnum(static_cast<unsigned char>(c)) || c == '.' || c == '-' || c == '_')) return false;
    return true;
}

long deadline_in(long ms) { return now_ms() + ms; }

int connect_to(const std::string& host, uint16_t port, long deadline, std::string* error, bool numeric) {
    addrinfo hints{};
    if (numeric) hints.ai_flags = AI_NUMERICHOST;
    hints.ai_family = AF_UNSPEC;
    hints.ai_socktype = SOCK_STREAM;
    addrinfo* res = nullptr;
    char service[8];
    snprintf(service, sizeof(service), "%u", port);
    if (const int rc = getaddrinfo(host.c_str(), service, &hints, &res); rc != 0) {
        *error = host + ": name lookup failed (" + gai_strerror(rc) + ")";
        return -1;
    }
    int fd = -1;
    for (addrinfo* a = res; a && fd < 0; a = a->ai_next) {
        // A host name comes from the app: the root companion must not become its way to this
        // phone's own services.
        if (!numeric && is_loopback(a->ai_addr)) continue;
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
        const long wait = remaining_ms(deadline);
        if (poll(&pfd, 1, wait < NET_TIMEOUT_S * 1000 ? wait : NET_TIMEOUT_S * 1000) <= 0 ||
            getsockopt(fd, SOL_SOCKET, SO_ERROR, &err, &len) != 0 || err) {
            close(fd);
            fd = -1;
        }
    }
    freeaddrinfo(res);
    if (fd < 0) {
        *error = host + ":" + service + ": no address accepted a connection";
        return -1;
    }
    fcntl(fd, F_SETFL, fcntl(fd, F_GETFL) & ~O_NONBLOCK);
    const long left = remaining_ms(deadline);
    timeval tv{left / 1000, (left % 1000) * 1000};
    setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));
    return fd;
}

int connect_proxy(const std::string& proxy, long deadline, std::string* error) {
    const size_t colon = proxy.rfind(':');
    return connect_to(proxy.substr(0, colon), static_cast<uint16_t>(atoi(proxy.c_str() + colon + 1)), deadline, error, true);
}

int connect_through(const std::string& proxy, const std::string& host, uint16_t port, long deadline,
                    std::string* error, int* status) {
    if (status) *status = -1;
    const int fd = connect_proxy(proxy, deadline, error);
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
        if (status) *status = reply.size() < 12 ? 0 : atoi(reply.substr(9, 3).c_str());
        *error = "proxy " + proxy + " refused CONNECT " + target + " (" +
                 (reply.empty() ? "no HTTP answer" : reply.substr(0, reply.find('\r'))) + ")";
        close(fd);
        return -1;
    }
    return fd;
}

}  // namespace ph::net
