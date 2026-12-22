// SPDX-License-Identifier: GPL-3.0-or-later
// pinning-haters — Zygisk-based TLS certificate pinning bypass for Android.
// Copyright (C) 2026 morkin1792 and contributors.
//
// This program is free software: you can redistribute it and/or modify it under the terms of the
// GNU General Public License as published by the Free Software Foundation, either version 3 of the
// License, or (at your option) any later version. This program is distributed WITHOUT ANY WARRANTY;
// see <https://www.gnu.org/licenses/> for details.
#pragma once

#include <stdint.h>

#include <string>

// Outgoing connections of the root companion, shared by the real-chain fetch and the relay.
namespace ph::net {

// A host name or IPv4 literal: the only thing an app-supplied name may be before it reaches a
// resolver, a CONNECT line or a file name.
bool valid_host(const std::string& h);

long deadline_in(long ms);

// Connected, blocking socket, or -1 with the reason in `error`. `deadline` (from deadline_in) bounds
// every address tried and is left on the socket as its read and write timeout. `numeric`: `host` is an
// address from our own config, so nothing is resolved and loopback is allowed.
int connect_to(const std::string& host, uint16_t port, long deadline, std::string* error, bool numeric = false);

// The same to host:port through the HTTP proxy "ip:port", with CONNECT. On failure `status` gets the
// proxy's HTTP status, 0 when it answered something else, or -1 when it was not reached at all.
int connect_through(const std::string& proxy, const std::string& host, uint16_t port, long deadline,
                    std::string* error, int* status = nullptr);

// The proxy itself, no CONNECT.
int connect_proxy(const std::string& proxy, long deadline, std::string* error);

}  // namespace ph::net
