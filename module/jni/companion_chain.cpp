// SPDX-License-Identifier: GPL-3.0-or-later
// pinning-haters — Zygisk-based TLS certificate pinning bypass for Android.
// Copyright (C) 2026 morkin1792 and contributors.
//
// This program is free software: you can redistribute it and/or modify it under the terms of the
// GNU General Public License as published by the Free Software Foundation, either version 3 of the
// License, or (at your option) any later version. This program is distributed WITHOUT ANY WARRANTY;
// see <https://www.gnu.org/licenses/> for details.
#include "companion_chain.h"

#include <arpa/inet.h>
#include <dlfcn.h>
#include <glob.h>
#include <dirent.h>
#include <fcntl.h>
#include <pthread.h>
#include <signal.h>
#include <stddef.h>
#include <stdio.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/uio.h>
#include <time.h>
#include <unistd.h>

#include <iterator>
#include <map>
#include <memory>
#include <set>
#include <string>
#include <utility>
#include <vector>

#include "companion.h"
#include "companion_net.h"
#include "config/config.h"
#include "ipc.h"

// The companion runs as root outside the app's uid, so the per-package redirect does not apply to
// it: a connection from here reaches the real server. It completes a TLS handshake with the
// platform BoringSSL (verification off: only the presented chain is wanted), and returns that chain.
// Results are cached for the life of the companion process, which outlives app launches.
namespace ph::chain {

namespace {

// The app waits while a chain is fetched, so failures are remembered, but only as long as they are worth
// it: a slow moment must not cost an app its server for long. A server that made the app wait twice is
// left alone for longer, and so is everything after several servers in a row that could not be reached:
// real_chain is on by default, also on a network where the phone reaches nothing itself.
constexpr time_t RETRY_S = 10;
constexpr time_t LONG_RETRY_S = 120;
constexpr long SLOW_MS = 1000;  // a failure that came sooner is no wait worth avoiding
constexpr int UNREACHED_BEFORE_PAUSE = 3;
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

bool is_address(const std::string& host) {
    in_addr address;
    return inet_pton(AF_INET, host.c_str(), &address) == 1;
}

using Der = std::vector<uint8_t>;

// The certificates the server on `fd` presents, leaf first; closes `fd`. `name` is null when the app would
// not send one either.
std::vector<Der> certificates_of(int fd, const char* name) {
    // BoringSSL writes with write(): a server that hangs up in the middle would end this process, which
    // serves every targeted app. Not every Zygisk host ignores the signal for its companions.
    sigset_t pipe_signal;
    sigemptyset(&pipe_signal);
    sigaddset(&pipe_signal, SIGPIPE);
    pthread_sigmask(SIG_BLOCK, &pipe_signal, nullptr);
    std::vector<Der> out;
    void* ctx = g_ssl.SSL_CTX_new(g_ssl.TLS_method());
    void* ssl = ctx ? g_ssl.SSL_new(ctx) : nullptr;
    // BoringSSL's client default is SSL_VERIFY_NONE: the handshake completes whatever is presented.
    if (ssl && (!name || g_ssl.SSL_set_tlsext_host_name(ssl, name) == 1) && g_ssl.SSL_set_fd(ssl, fd) == 1) {
        // The result does not matter: a TLS 1.2 server that wants a client certificate ends the
        // handshake after it has shown its own certificates.
        g_ssl.SSL_connect(ssl);
        if (const void* sk = g_ssl.SSL_get0_peer_certificates(ssl)) {
            for (size_t i = 0, n = g_ssl.sk_num(sk); i < n; i++) {
                const void* buf = g_ssl.sk_value(sk, i);
                const uint8_t* der = g_ssl.CRYPTO_BUFFER_data(buf);
                out.emplace_back(der, der + g_ssl.CRYPTO_BUFFER_len(buf));
            }
        }
    }
    if (ssl) g_ssl.SSL_free(ssl);
    if (ctx) g_ssl.SSL_CTX_free(ctx);
    close(fd);
    return out;
}

// [uint32 len][der]... leaf first, or empty. `reached`: there was a connection to the server.
std::vector<uint8_t> fetch_chain(const std::string& host, uint16_t port, const std::string& proxy, bool* reached) {
    std::vector<uint8_t> out;
    *reached = false;
    pthread_once(&g_ssl_once, load_ssl);
    if (!g_ssl_ok) return out;
    // The app waits 8 s for the answer (tls/peer_chain.cpp); 6 s leaves room for the reply.
    const long deadline = net::deadline_in(6000);
    std::string error;
    const int fd = proxy.empty() ? net::connect_to(host, port, deadline, &error)
                                 : net::connect_through(proxy, host, port, deadline, &error);
    if (fd < 0) {
        note("real_chain: %s", error.c_str());
        return out;
    }
    *reached = true;
    // An address is never sent as a server name; without one the server presents what the app would get.
    for (const Der& der : certificates_of(fd, is_address(host) ? nullptr : host.c_str())) {
        const auto len = static_cast<uint32_t>(der.size());
        if (out.size() + 4 + len > ipc::CHAIN_MAX) break;
        out.insert(out.end(), reinterpret_cast<const uint8_t*>(&len), reinterpret_cast<const uint8_t*>(&len) + 4);
        out.insert(out.end(), der.begin(), der.end());
    }
    if (out.empty()) note("real_chain: %s:%u: TLS handshake failed or no chain presented", host.c_str(), port);
    return out;
}

// ---- trust_proxy_ca ----------------------------------------------------------------------------

struct X509Api {
    void* (*d2i_X509)(void** out, const uint8_t** in, long len);
    void* (*X509_get_subject_name)(const void* x);
    void* (*X509_get_issuer_name)(const void* x);
    int (*X509_NAME_cmp)(const void* a, const void* b);
    unsigned long (*X509_NAME_hash_old)(const void* name);
    void (*X509_free)(void* x);
};
X509Api g_x509{};
bool g_x509_ok = false;
pthread_once_t g_x509_once = PTHREAD_ONCE_INIT;

void load_x509() {
    void* crypto = dlopen("libcrypto.so", RTLD_NOW | RTLD_LOCAL);
    if (!crypto) return;
#define LOADX(name) g_x509.name = reinterpret_cast<decltype(g_x509.name)>(dlsym(crypto, #name))
    LOADX(d2i_X509);
    LOADX(X509_get_subject_name);
    LOADX(X509_get_issuer_name);
    LOADX(X509_NAME_cmp);
    LOADX(X509_NAME_hash_old);
    LOADX(X509_free);
#undef LOADX
    g_x509_ok = g_x509.d2i_X509 && g_x509.X509_get_subject_name && g_x509.X509_get_issuer_name && g_x509.X509_NAME_cmp &&
                g_x509.X509_NAME_hash_old && g_x509.X509_free;
}

// A CA certificate as Android stores it: the file name is the OpenSSL "old" subject hash.
struct Ca {
    unsigned long hash;
    std::vector<uint8_t> der;
};

// Parses `der`; true and the subject hash when it is a self-signed certificate (a root).
bool root_hash(const std::vector<uint8_t>& der, unsigned long* hash) {
    pthread_once(&g_x509_once, load_x509);
    if (!g_x509_ok) return false;
    const uint8_t* p = der.data();
    void* x = g_x509.d2i_X509(nullptr, &p, static_cast<long>(der.size()));
    if (!x) return false;
    const void* subject = g_x509.X509_get_subject_name(x);
    const bool self_signed = g_x509.X509_NAME_cmp(subject, g_x509.X509_get_issuer_name(x)) == 0;
    *hash = g_x509.X509_NAME_hash_old(subject);
    g_x509.X509_free(x);
    return self_signed;
}

// The interception proxy sends its own CA after the certificate it makes up for the host: a TLS
// handshake with it, for any name, ends with that CA. Burp, mitmproxy and Caido all do.
bool ca_from_proxy(const std::string& redirect, int timeout_ms, Ca* out) {
    if (redirect.empty()) return false;
    pthread_once(&g_ssl_once, load_ssl);
    if (!g_ssl_ok) return false;
    // A plain HTTP proxy wants CONNECT first; a listener that only takes redirected TLS refuses it and
    // gets the handshake.
    const long deadline = net::deadline_in(timeout_ms);
    std::string error;
    int status = 0;
    int fd = net::connect_through(redirect, "example.com", 443, deadline, &error, &status);
    if (fd < 0 && status >= 0) fd = net::connect_proxy(redirect, deadline, &error);
    if (fd < 0) return false;
    std::vector<Der> chain = certificates_of(fd, "example.com");
    if (chain.size() < 2) return false;
    out->der = std::move(chain.back());
    return root_hash(out->der, &out->hash);
}

// Fallback: the CAs the user installed on the phone (Settings > Security > Install a certificate).
std::vector<Ca> user_cas(uid_t uid) {
    std::vector<Ca> out;
    const std::string dir = "/data/misc/user/" + std::to_string(uid / 100000) + "/cacerts-added/";
    DIR* d = opendir(dir.c_str());
    if (!d) return out;
    while (dirent* e = readdir(d)) {
        if (e->d_name[0] == '.') continue;
        const std::string path = dir + e->d_name;
        FILE* f = fopen(path.c_str(), "rbe");
        if (!f) continue;
        Ca ca;
        uint8_t buf[4096];
        size_t n;
        while ((n = fread(buf, 1, sizeof(buf), f)) > 0 && ca.der.size() < 64 * 1024) ca.der.insert(ca.der.end(), buf, buf + n);
        fclose(f);
        if (root_hash(ca.der, &ca.hash)) out.push_back(std::move(ca));  // these files are DER
    }
    closedir(d);
    return out;
}

std::string base64(const uint8_t* p, size_t n);
std::string pem_of(const std::vector<uint8_t>& der) {
    return "-----BEGIN CERTIFICATE-----\n" + base64(der.data(), der.size()) + "-----END CERTIFICATE-----\n";
}

std::string mount_ns(pid_t pid) {
    char path[32], link[64] = {};
    snprintf(path, sizeof(path), "/proc/%d/ns/mnt", pid);
    const ssize_t n = readlink(path, link, sizeof(link) - 1);
    return n > 0 ? std::string(link, n) : std::string();
}

pid_t parent_of(pid_t pid) {
    char path[32], buf[512] = {};
    snprintf(path, sizeof(path), "/proc/%d/stat", pid);
    const int fd = open(path, O_RDONLY | O_CLOEXEC);
    if (fd < 0) return -1;
    const ssize_t n = read(fd, buf, sizeof(buf) - 1);
    close(fd);
    const char* end = n > 0 ? strrchr(buf, ')') : nullptr;  // the name may hold spaces and parentheses
    int ppid = -1;
    return end && sscanf(end + 1, " %*c %d", &ppid) == 1 ? ppid : -1;
}

// The mount must land in a namespace of the app's own: never the companion's, init's or zygote's
// (an isolated or MOUNT_EXTERNAL_NONE process can share zygote's), or every app would see the CA.
bool own_mount_ns(pid_t pid, const std::string& ns) {
    return !ns.empty() && ns != mount_ns(getpid()) && ns != mount_ns(1) && ns != mount_ns(parent_of(pid));
}

bool write_file(const std::string& path, const std::string& data) {
    const int fd = open(path.c_str(), O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0644);
    if (fd < 0) return false;
    const bool ok = write_all(fd, data.data(), data.size());
    close(fd);
    return ok;
}

bool still_the_app(pid_t pid, uid_t uid);

// The app's own mount namespace gets, over each system CA directory, a tmpfs holding the original
// files plus the given CAs. A tmpfs line is all /proc/self/mountinfo shows: no path of ours. The
// originals are staged from the companion's view (the global one) before entering the app's; the CA
// files are written here, each under the first free "<hash>.<n>" name, because hashed lookups
// (conscrypt, OpenSSL) stop at the first missing index.
bool install_cas(pid_t pid, uid_t uid, const std::string& ns, const std::string& package, const std::vector<Ca>& cas) {
    const char* dirs[] = {"/system/etc/security/cacerts", "/apex/com.android.conscrypt/cacerts"};
    const std::string stage = std::string(config::DIR) + "/ca/" + package + "-" + std::to_string(pid);
    mkdir(config::DIR, 0700);
    mkdir((std::string(config::DIR) + "/ca").c_str(), 0700);
    // Leftovers of a run that died with this pid go now, not in the script: the CA files below are
    // written before the script runs.
    if (FILE* p = popen(("rm -rf '" + stage + "'").c_str(), "r")) pclose(p);
    std::string script;
    bool any = false;
    for (int i = 0; i < 2; i++) {
        if (access(dirs[i], F_OK) != 0) continue;
        const std::string extra = stage + "/x" + std::to_string(i);
        if (mkdir(stage.c_str(), 0700) != 0 && errno != EEXIST) return false;
        if (mkdir(extra.c_str(), 0700) != 0) return false;
        for (const Ca& ca : cas) {
            char name[32];
            for (int n = 0; n < 100; n++) {
                snprintf(name, sizeof(name), "%08lx.%d", ca.hash, n);
                if (access((std::string(dirs[i]) + "/" + name).c_str(), F_OK) != 0 &&
                    access((extra + "/" + name).c_str(), F_OK) != 0)
                    break;
            }
            if (!write_file(extra + "/" + name, pem_of(ca.der))) return false;
        }
        // A copy that fails ends the script before "mounted": nothing is mounted from a partial one.
        const std::string staged = stage + "/d" + std::to_string(i);
        script += std::string("cp -rp ") + dirs[i] + "/. '" + staged + "' && cp '" + extra + "'/* '" + staged + "'/ || { rm -rf '" +
                  stage + "'; exit 1; }\n";
        any = true;
    }
    if (!any || !still_the_app(pid, uid) || mount_ns(pid) != ns) {
        script += "rm -rf '" + stage + "'\n";
        if (FILE* p = popen(script.c_str(), "r")) pclose(p);
        return false;
    }
    script += "nsenter -t " + std::to_string(pid) + " -m -- sh -c '\n";
    for (int i = 0; i < 2; i++) {
        const std::string src = stage + "/d" + std::to_string(i);
        // The label is copied from the original directory: a context= mount option is refused to the
        // root manager's domain, a relabel of the files afterwards is not. Any failure after the
        // mount takes the mount away again: an empty or unlabelled CA folder breaks every TLS check.
        script += std::string("if [ -d ") + dirs[i] + " ] && [ -d \"" + src + "\" ]; then\n"
                  "  ctx=$(ls -Zd " + dirs[i] + " | cut -d\" \" -f1)\n"
                  "  mount -t tmpfs -o mode=755 tmpfs " + dirs[i] + " || exit 1\n"
                  "  if cp \"" + src + "\"/* " + dirs[i] + "/ && chmod 644 " + dirs[i] + "/* && chcon -R $ctx " + dirs[i] + "; then\n"
                  "    mount -o remount,ro " + dirs[i] + "\n"
                  "  else\n"
                  "    umount " + dirs[i] + "; exit 1\n"
                  "  fi\n"
                  "fi\n";
    }
    script += "echo mounted'\nrc=$?\nrm -rf '" + stage + "'\nexit $rc\n";
    FILE* p = popen(script.c_str(), "r");
    if (!p) return false;
    char out[64] = {};
    const size_t n = fread(out, 1, sizeof(out) - 1, p);
    pclose(p);
    return std::string(out, n).find("mounted") != std::string::npos;
}

bool proxy_ca(pid_t pid, uid_t uid, const std::string& package, const std::string& redirect) {
    const std::string ns = mount_ns(pid);
    if (!own_mount_ns(pid, ns)) {
        note("trust_proxy_ca: %s (pid %d) shares a mount namespace with zygote or the system; not mounting", package.c_str(), pid);
        return false;
    }
    std::vector<Ca> cas;
    Ca from_proxy;
    // The app waits 6 s for the whole answer (tls/peer_chain.cpp), mount included.
    const bool fetched = ca_from_proxy(redirect, 3000, &from_proxy);
    if (fetched) cas.push_back(std::move(from_proxy));
    else cas = user_cas(uid);
    if (cas.empty()) {
        note("trust_proxy_ca: %s: no CA (the proxy %s sent no root, and the phone has no user CA)", package.c_str(),
             redirect.empty() ? "(none set)" : redirect.c_str());
        return false;
    }
    const bool ok = install_cas(pid, uid, ns, package, cas);
    note("trust_proxy_ca: %s: %s (%zu CA from %s)", package.c_str(), ok ? "in place" : "mount failed", cas.size(),
         fetched ? "the proxy" : "the user store");
    return ok;
}

struct Cached {
    time_t until;
    std::vector<uint8_t> chain;
};
pthread_mutex_t g_cache_lock = PTHREAD_MUTEX_INITIALIZER;
std::map<std::string, Cached> g_cache;  // "host:port" → chain; an empty chain is a remembered failure
std::set<std::string> g_running;        // keys being fetched now
pthread_cond_t g_fetched = PTHREAD_COND_INITIALIZER;
int g_unreached = 0;                    // servers in a row that kept the app waiting and never answered
time_t g_paused_until = 0;
std::string g_last_proxy;               // a changed proxy setting forgets the failures

std::vector<uint8_t> chain_for(const std::string& host, uint16_t port, const std::string& proxy) {
    const std::string key = host + ":" + std::to_string(port);
    pthread_mutex_lock(&g_cache_lock);
    while (g_running.count(key)) pthread_cond_wait(&g_fetched, &g_cache_lock);
    const time_t now = time(nullptr);
    if (proxy != g_last_proxy) {
        g_last_proxy = proxy;
        g_unreached = 0;
        g_paused_until = 0;
        for (auto it = g_cache.begin(); it != g_cache.end();) it = it->second.chain.empty() ? g_cache.erase(it) : std::next(it);
    }
    const auto it = g_cache.find(key);
    // The second half: a clock that was set back must not keep an entry for longer than intended.
    const bool fresh = it != g_cache.end() && now < it->second.until && it->second.until - now <= CACHE_TTL_S;
    const bool failed_before = it != g_cache.end() && it->second.chain.empty();
    if (fresh || now < g_paused_until) {
        std::vector<uint8_t> hit = fresh ? it->second.chain : std::vector<uint8_t>{};
        pthread_mutex_unlock(&g_cache_lock);
        return hit;
    }
    g_running.insert(key);
    pthread_mutex_unlock(&g_cache_lock);
    const long started = net::deadline_in(0);
    bool reached;
    std::vector<uint8_t> chain = fetch_chain(host, port, proxy, &reached);
    const bool slow = net::deadline_in(0) - started >= SLOW_MS;
    const time_t ttl = !chain.empty() ? CACHE_TTL_S : slow && failed_before ? LONG_RETRY_S : RETRY_S;
    pthread_mutex_lock(&g_cache_lock);
    if (g_cache.size() >= 512) g_cache.clear();  // ponytail: crude bound; an app naming endless hosts refills it
    g_cache[key] = {time(nullptr) + ttl, chain};
    g_running.erase(key);
    pthread_cond_broadcast(&g_fetched);
    if (reached) {
        g_unreached = 0;
    } else if (slow && !failed_before && !is_address(host) && ++g_unreached >= UNREACHED_BEFORE_PAUSE) {
        // Apps try lists of addresses, dead ones included: those say nothing about the phone's network.
        // Nor does one server that is tried again and again.
        g_unreached = 0;
        g_paused_until = time(nullptr) + LONG_RETRY_S;
        note("real_chain: %d servers in a row could not be reached; not fetching for %ld s (does the phone reach the internet? see real_chain_proxy)",
             UNREACHED_BEFORE_PAUSE, static_cast<long>(LONG_RETRY_S));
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
    std::string redirect;
    uint8_t flags;    // FlagBits the companion granted this process
    uint32_t flags2;  // Flag2Bits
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
    if (DIR* d = opendir((dir + "/" + package).c_str())) {  // a bound on what an app can make root write
        int files = 0;
        while (readdir(d)) files++;
        closedir(d);
        if (files > 64 + 2) return;
    }
    char name[400];
    snprintf(name, sizeof(name), "%s/%s/%s-%08x.pem", dir.c_str(), package.c_str(), net::valid_host(host) ? host.c_str() : "unknown", hash);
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

bool spawn(void* (*fn)(void*), void* arg) {
    pthread_t t;
    pthread_attr_t attr;
    pthread_attr_init(&attr);
    pthread_attr_setdetachstate(&attr, PTHREAD_CREATE_DETACHED);
    const bool ok = pthread_create(&t, &attr, fn, arg) == 0;
    pthread_attr_destroy(&attr);
    return ok;
}

struct Server {
    std::string host;
    uint16_t port;
    std::string proxy;
};

void* prefetch_thread(void* arg) {
    const std::unique_ptr<Server> s(static_cast<Server*>(arg));
    chain_for(s->host, s->port, s->proxy);
    return nullptr;
}

void* serve_thread(void* arg) {
    const Channel ch = *static_cast<Channel*>(arg);
    delete static_cast<Channel*>(arg);
    ipc::ChainRequest rq;
    bool proxy_ca_done = false;
    // Ends when the app process exits (EOF on the request pipe) or breaks the protocol.
    while (read_all(ch.request, &rq, sizeof(rq))) {
        if (rq.host_len == 0 || rq.host_len > ipc::CHAIN_HOST_MAX || rq.blob_len > ipc::CLIENT_CERT_MAX) break;
        std::string host(rq.host_len, '\0');
        if (!read_all(ch.request, host.data(), rq.host_len)) break;
        // The app process is not trusted: it gets only the kinds this package was granted, and the
        // proxy CA once.
        if (rq.kind == ipc::MSG_PROXY_CA) {
            if (!(ch.flags2 & FLAG2_PROXY_CA) || proxy_ca_done) break;
            proxy_ca_done = true;
            const uint32_t length = proxy_ca(ch.pid, ch.uid, ch.package, ch.redirect) ? 1 : 0;
            if (!still_the_app(ch.pid, ch.uid) ||
                !write_remote(ch.pid, rq.reply_addr + offsetof(ipc::ChainReply, length), &length, sizeof(length)) ||
                !write_remote(ch.pid, rq.reply_addr + offsetof(ipc::ChainReply, id), &rq.id, sizeof(rq.id)))
                break;
            continue;
        }
        if (rq.kind == ipc::MSG_CLIENT_CERT) {
            std::vector<uint8_t> blob(rq.blob_len);
            if (rq.blob_len && !read_all(ch.request, blob.data(), rq.blob_len)) break;
            if (!(ch.flags & FLAG_CLIENT_CERT)) break;
            save_client_cert(ch.package, host, blob);
            continue;
        }
        if ((rq.kind != ipc::MSG_CHAIN && rq.kind != ipc::MSG_INTERCEPTION_CAS) || !(ch.flags & FLAG_REAL_CHAIN) ||
            rq.blob_len || !rq.reply_addr)
            break;
        std::vector<uint8_t> chain;
        if (rq.kind == ipc::MSG_INTERCEPTION_CAS) chain = interception_cas(ch.uid, ch.redirect);
        else if (net::valid_host(host) && rq.port) chain = chain_for(host, rq.port, ch.proxy);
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

bool reads_system_ca_files(const char* package) {
    // The library files: extracted next to the APK, or stored uncompressed inside it (the name is in
    // the zip's central directory, at the end of the file).
    static const char* const libs[] = {"libgojni.so"};
    for (const char* lib : libs) {
        char pattern[512];
        snprintf(pattern, sizeof(pattern), "/data/app/*/%s-*/lib/arm64/%s", package, lib);
        glob_t g{};
        const bool extracted = glob(pattern, 0, nullptr, &g) == 0 && g.gl_pathc > 0;
        globfree(&g);
        if (extracted) return true;
    }
    char pattern[512];
    snprintf(pattern, sizeof(pattern), "/data/app/*/%s-*/*.apk", package);
    glob_t g{};
    bool found = false;
    if (glob(pattern, 0, nullptr, &g) == 0) {
        for (size_t i = 0; i < g.gl_pathc && !found; i++) {
            FILE* f = fopen(g.gl_pathv[i], "rbe");
            if (!f) continue;
            static thread_local std::vector<char> tail(2 * 1024 * 1024);
            fseeko(f, 0, SEEK_END);
            const off_t size = ftello(f);
            const off_t from = size > static_cast<off_t>(tail.size()) ? size - static_cast<off_t>(tail.size()) : 0;
            fseeko(f, from, SEEK_SET);
            const size_t n = fread(tail.data(), 1, tail.size(), f);
            fclose(f);
            for (const char* lib : libs) {
                const std::string entry = std::string("lib/arm64-v8a/") + lib;
                found = found || memmem(tail.data(), n, entry.data(), entry.size()) != nullptr;
            }
        }
    }
    globfree(&g);
    return found;
}

bool has_http_engine() {
    // One library per module version; the module's Google Play updates changed its name twice.
    for (const char* pattern : {"libhttpengine.so", "libmainlinecronet.*", "libcronet.*"}) {
        glob_t g{};
        const bool found = glob((std::string("/apex/com.android.tethering/lib64/") + pattern).c_str(), 0, nullptr, &g) == 0;
        globfree(&g);
        if (found) return true;
    }
    return false;
}

std::vector<uint8_t> interception_cas(unsigned uid, const std::string& redirect) {
    // One proxy at a time is the normal case, so one entry. The lock is held during the fetch: the
    // processes of an app start together and should not each ask the proxy.
    static pthread_mutex_t lock = PTHREAD_MUTEX_INITIALIZER;
    static std::string cached_for;
    static time_t cached_until = 0;
    static Ca cached;  // empty der: the proxy did not answer or sent no root
    std::vector<Ca> cas;
    if (!redirect.empty()) {
        pthread_mutex_lock(&lock);
        const time_t now = time(nullptr);
        if (redirect != cached_for || now >= cached_until || cached_until - now > 60) {
            Ca ca;
            const bool fetched = ca_from_proxy(redirect, 1500, &ca);
            cached = fetched ? std::move(ca) : Ca{};
            cached_for = redirect;
            cached_until = time(nullptr) + (fetched ? 60 : 20);
        }
        if (!cached.der.empty()) cas.push_back(cached);
        pthread_mutex_unlock(&lock);
    }
    if (cas.empty()) cas = user_cas(uid);
    std::vector<uint8_t> out;
    for (const Ca& ca : cas) {
        const auto len = static_cast<uint32_t>(ca.der.size());
        if (out.size() + 4 + len > ipc::CHAIN_MAX) break;
        out.insert(out.end(), reinterpret_cast<const uint8_t*>(&len), reinterpret_cast<const uint8_t*>(&len) + 4);
        out.insert(out.end(), ca.der.begin(), ca.der.end());
    }
    return out;
}

void serve(int request_fd, int pid, unsigned uid, const char* package, const char* proxy, const char* redirect,
           uint8_t flags, uint32_t flags2) {
    auto* ch = new Channel{request_fd, static_cast<pid_t>(pid), static_cast<uid_t>(uid), package, proxy, redirect, flags, flags2};
    if (!spawn(serve_thread, ch)) {
        delete ch;
        close(request_fd);
    }
}

void prefetch(const std::string& host, uint16_t port, const std::string& proxy) {
    auto* s = new Server{host, port, proxy};
    if (!spawn(prefetch_thread, s)) delete s;
}

}  // namespace ph::chain
