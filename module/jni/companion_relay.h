// SPDX-License-Identifier: GPL-3.0-or-later
// pinning-haters — Zygisk-based TLS certificate pinning bypass for Android.
// Copyright (C) 2026 morkin1792 and contributors.
//
// This program is free software: you can redistribute it and/or modify it under the terms of the
// GNU General Public License as published by the Free Software Foundation, either version 3 of the
// License, or (at your option) any later version. This program is distributed WITHOUT ANY WARRANTY;
// see <https://www.gnu.org/licenses/> for details.
#pragma once

#include <stddef.h>
#include <stdint.h>
#include <sys/types.h>

#include <string>

// The relay between a redirected app and its proxy. The firewall rule of `redirect` sends the app's
// connections here instead of straight to the proxy; the relay reads where each one was really going
// and asks the proxy for it with CONNECT, the way any client with a proxy setting does.
namespace ph::relay {

enum class Log : uint8_t { OFF, FAILURES, ALL };

// Told about each TLS connection that names its server, before the proxy is asked for it. Must not block.
using OnTls = void (*)(const std::string& package, const std::string& host, uint16_t port);

// Starts the listener for `uid`, or keeps the one it has when the proxy is the same. Returns its
// address, "127.x.y.z:port", or an empty string when it could not listen. start and stop are called
// with the caller's own lock held.
std::string start(uid_t uid, const std::string& package, const std::string& proxy, Log log, OnTls on_tls = nullptr);
// Stops listening. Connections already open are served to their end.
void stop(uid_t uid);

// The pieces of the above, separate for the host test.

// The host name and the protocols (comma separated) a TLS ClientHello asks for. `p` starts at the
// record header. False when it is not a well-formed ClientHello.
bool client_hello(const uint8_t* p, size_t n, std::string* sni, std::string* alpn);
// The Host header of a plain HTTP request, without its port; empty when there is none.
std::string http_host(const uint8_t* p, size_t n);
// Serves one connection, on the calling thread, until both sides are done. Closes `client`.
void tunnel(int client, const std::string& ip, uint16_t port, const std::string& package, const std::string& proxy, Log log,
            OnTls on_tls = nullptr);

}  // namespace ph::relay
