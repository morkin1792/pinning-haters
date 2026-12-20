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

// Companion side of real_chain: fetch the certificate chain a server really presents.
namespace ph::chain {
// Takes ownership of the request pipe and answers ChainRequests on a detached thread until the app
// process closes its end. Replies are written into `pid`'s memory, only while it runs as `uid`.
// Client certificates the app uploads (export_client_cert) are written under
// /data/adb/pinning_haters/client_certs/<package>/.
// `proxy` is "ip:port" of an HTTP CONNECT proxy to fetch chains through, or "" for direct.
// `redirect` is the package's interception proxy ("ip:port" or ""), the source of its CA.
// `flags`/`flags2`: what the companion granted this process (Decision); other request kinds end the channel.
void serve(int request_fd, int pid, unsigned uid, const char* package, const char* proxy, const char* redirect,
           uint8_t flags, uint32_t flags2);
// Does the package ship a library whose TLS trusts the system CA files directly (Unity, Go)?
bool reads_system_ca_files(const char* package);
}  // namespace ph::chain
