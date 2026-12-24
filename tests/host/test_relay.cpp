// SPDX-License-Identifier: GPL-3.0-or-later
// Host-side test for the relay between a redirected app and its proxy: a scripted proxy on loopback,
// a socket pair as the app.
#include <arpa/inet.h>
#include <netinet/in.h>
#include <stdarg.h>
#include <stdio.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

#include <functional>
#include <mutex>
#include <string>
#include <thread>

#include "companion_net.h"
#include "companion_relay.h"

static std::mutex g_log_lock;
static std::string g_log;
namespace ph {
void note(const char* fmt, ...) {
    char line[1200];
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(line, sizeof(line), fmt, ap);
    va_end(ap);
    const std::lock_guard<std::mutex> hold(g_log_lock);
    g_log += std::string(line) + "\n";
}
}  // namespace ph

using namespace ph;

static int checks = 0;
#define CHECK(cond)                                                          \
    do {                                                                     \
        checks++;                                                            \
        if (!(cond)) {                                                       \
            fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond); \
            fprintf(stderr, "log:\n%s", g_log.c_str());                      \
            exit(1);                                                         \
        }                                                                    \
    } while (0)

static std::string be16(size_t v) { return {static_cast<char>(v >> 8), static_cast<char>(v)}; }
static std::string extension(int type, const std::string& body) { return be16(type) + be16(body.size()) + body; }

static std::string hello(const std::string& sni, const std::string& alpn_wire) {
    std::string ext = extension(43, std::string("\x02\x03\x04", 3));
    if (!sni.empty()) ext += extension(0, be16(sni.size() + 3) + '\0' + be16(sni.size()) + sni);
    if (!alpn_wire.empty()) ext += extension(16, be16(alpn_wire.size()) + alpn_wire);
    std::string body = std::string("\x03\x03", 2) + std::string(32, 'r') + '\x20' + std::string(32, 's') +
                       be16(4) + std::string("\x13\x01\x13\x02", 4) + std::string("\x01\x00", 2) + be16(ext.size()) + ext;
    body = std::string("\x01\x00", 2) + be16(body.size()) + body;
    return std::string("\x16\x03\x01", 3) + be16(body.size()) + body;
}

static bool parse(const std::string& s, std::string* sni, std::string* alpn) {
    sni->clear();
    alpn->clear();
    // An exact-size heap copy, so that AddressSanitizer sees a read past the end.
    std::unique_ptr<uint8_t[]> p(new uint8_t[s.size()]);
    memcpy(p.get(), s.data(), s.size());
    return relay::client_hello(p.get(), s.size(), sni, alpn);
}

static std::string read_until(int fd, const char* end) {
    std::string s;
    char c;
    while ((s.size() < strlen(end) || s.compare(s.size() - strlen(end), strlen(end), end) != 0) && read(fd, &c, 1) == 1) s += c;
    return s;
}
static std::string read_n(int fd, size_t n) {
    std::string s(n, 0);
    size_t got = 0;
    while (got < n) {
        const ssize_t r = read(fd, s.data() + got, n - got);
        if (r <= 0) break;
        got += static_cast<size_t>(r);
    }
    s.resize(got);
    return s;
}
static void put(int fd, const std::string& s) {
    for (size_t off = 0; off < s.size();) {
        const ssize_t w = send(fd, s.data() + off, s.size() - off, MSG_NOSIGNAL);
        if (w <= 0) return;
        off += static_cast<size_t>(w);
    }
}

static std::string g_told;  // by the relay about TLS connections
static void on_tls(const std::string& package, const std::string& host, uint16_t port) {
    g_told += package + " " + host + ":" + std::to_string(port) + "\n";
}

// Runs one connection of the app through the relay. `proxy_side` gets the listening socket.
static void run(const std::function<void(int)>& app_side, const std::function<void(int)>& proxy_side, relay::Log log) {
    g_log.clear();
    g_told.clear();
    const int l = socket(AF_INET, SOCK_STREAM, 0);
    sockaddr_in a{};
    socklen_t len = sizeof(a);
    a.sin_family = AF_INET;
    a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    CHECK(bind(l, reinterpret_cast<sockaddr*>(&a), len) == 0 && listen(l, 8) == 0);
    getsockname(l, reinterpret_cast<sockaddr*>(&a), &len);
    int pair[2];
    CHECK(socketpair(AF_UNIX, SOCK_STREAM, 0, pair) == 0);
    std::thread proxy(proxy_side, l), app([&] {
        app_side(pair[0]);
        close(pair[0]);
    });
    relay::tunnel(pair[1], "203.0.113.7", 443, "com.example.app", "127.0.0.1:" + std::to_string(ntohs(a.sin_port)), log, on_tls);
    app.join();
    proxy.join();
    close(l);
}
static bool logged(const char* s) { return g_log.find(s) != std::string::npos; }

int main() {
    std::string sni, alpn;
    const std::string full = hello("api.example.com", std::string("\x02h2\x08http/1.1", 12));
    CHECK(parse(full, &sni, &alpn) && sni == "api.example.com" && alpn == "h2,http/1.1");
    CHECK(parse(hello("", ""), &sni, &alpn) && sni.empty() && alpn.empty());
    for (size_t i = 0; i < full.size(); i++) {  // the app is not trusted: no input may read out of bounds
        parse(full.substr(0, i), &sni, &alpn);
        std::string bent = full;
        for (int v : {0, 1, 0x7f, 0xff}) {
            bent[i] = static_cast<char>(v);
            parse(bent, &sni, &alpn);
        }
    }
    const auto host = [](const std::string& s) { return relay::http_host(reinterpret_cast<const uint8_t*>(s.data()), s.size()); };
    CHECK(host("GET / HTTP/1.1\r\nAccept: */*\r\nHOST: a.example:8080\r\n\r\n") == "a.example");
    CHECK(host("GET / HTTP/1.1\r\nHost:a.example\r\n\r\n") == "a.example");
    CHECK(host("GET / HTTP/1.1\r\nHost: a.exam").empty());  // cut short
    CHECK(host("GET / HTTP/1.1\r\n\r\n").empty() && host("").empty());

    // The normal case: CONNECT by name, then a megabyte each way at the same time, then the app closes
    // its sending side and still gets what the proxy sends after that.
    const std::string big_up(1 << 20, 'u'), big_down(1 << 20, 'd');
    std::string connect, told_first, got_hello, got_up, got_down, tail;
    run([&](int fd) {
            put(fd, full);
            std::thread reader([&] { got_down = read_n(fd, big_down.size()); });
            put(fd, big_up);
            reader.join();
            shutdown(fd, SHUT_WR);
            tail = read_n(fd, 100);
        },
        [&](int l) {
            const int c = accept(l, nullptr, nullptr);
            connect = read_until(c, "\r\n\r\n");
            told_first = g_told;
            put(c, "HTTP/1.1 200 Connection established\r\n\r\n");
            got_hello = read_n(c, full.size());
            std::thread reader([&] { got_up = read_n(c, big_up.size() + 1); });  // ends at the app's EOF
            put(c, big_down);
            reader.join();
            put(c, "bye");
            close(c);
        },
        relay::Log::ALL);
    CHECK(connect == "CONNECT api.example.com:443 HTTP/1.1\r\nHost: api.example.com:443\r\n\r\n");
    CHECK(told_first == "com.example.app api.example.com:443\n" && g_told == told_first);
    CHECK(got_hello == full && got_up == big_up && got_down == big_down && tail == "bye");
    CHECK(logged("com.example.app: api.example.com:443 (203.0.113.7, tls h2,http/1.1)") && logged("closed by the app"));

    // Without a host name, or with one that is not a host name, the proxy is asked for the address.
    for (const std::string& h : {hello("", ""), hello("a\r\nX: y", "")}) {
        run([&](int fd) { put(fd, h); read_n(fd, 1); }, [&](int l) {
                const int c = accept(l, nullptr, nullptr);
                connect = read_until(c, "\r\n\r\n");
                close(c);
                close(accept(l, nullptr, nullptr));
            }, relay::Log::FAILURES);
        CHECK(connect == "CONNECT 203.0.113.7:443 HTTP/1.1\r\nHost: 203.0.113.7:443\r\n\r\n");
        CHECK(logged("refused CONNECT 203.0.113.7:443 (no HTTP answer)") && logged("no host name") && g_told.empty());
    }

    // Plain HTTP is asked for by its Host header.
    run([&](int fd) { put(fd, "GET / HTTP/1.1\r\nHost: plain.example\r\n\r\n"); got_down = read_n(fd, 2); },
        [&](int l) {
            const int c = accept(l, nullptr, nullptr);
            connect = read_until(c, "\r\n\r\n");
            put(c, "HTTP/1.0 200 OK\r\n\r\n");
            read_until(c, "\r\n\r\n");
            put(c, "ok");
            close(c);
        }, relay::Log::FAILURES);
    CHECK(connect.rfind("CONNECT plain.example:443 ", 0) == 0 && got_down == "ok" && g_log.empty() && g_told.empty());

    // A listener that does not know CONNECT gets the connection as the app made it.
    run([&](int fd) { put(fd, full); got_down = read_n(fd, 2); },
        [&](int l) {
            int c = accept(l, nullptr, nullptr);
            read_until(c, "\r\n\r\n");
            put(c, "HTTP/1.1 400 Bad Request\r\n\r\n");
            close(c);
            c = accept(l, nullptr, nullptr);
            got_hello = read_n(c, full.size());
            put(c, "ok");
            close(c);
        }, relay::Log::FAILURES);
    CHECK(got_hello == full && got_down == "ok" && logged("(HTTP/1.1 400 Bad Request)"));

    // The app that rejects the proxy's certificate: an alert, then gone.
    run([&](int fd) { put(fd, full); read_n(fd, 1000); put(fd, std::string("\x15\x03\x03\x00\x02\x02\x2e", 7)); },
        [&](int l) {
            const int c = accept(l, nullptr, nullptr);
            read_until(c, "\r\n\r\n");
            put(c, "HTTP/1.1 200 OK\r\n\r\n");
            read_n(c, full.size());
            put(c, std::string(1000, 'c'));
            read_n(c, 100);
            close(c);
        }, relay::Log::FAILURES);
    CHECK(logged("certificate refused, or a spare connection"));

    // The proxy's answer stops half way and the app does not wait: no answer to the ServerHello at all.
    run([&](int fd) { put(fd, full); read_n(fd, 100); },
        [&](int l) {
            const int c = accept(l, nullptr, nullptr);
            read_until(c, "\r\n\r\n");
            put(c, "HTTP/1.1 200 OK\r\n\r\n");
            read_n(c, full.size());
            put(c, std::string(100, 's'));
            read_n(c, 1);
            close(c);
        }, relay::Log::FAILURES);
    CHECK(logged("before the handshake was finished"));

    // The proxy is not there.
    int pair[2];
    CHECK(socketpair(AF_UNIX, SOCK_STREAM, 0, pair) == 0);
    put(pair[0], full);
    g_log.clear();
    relay::tunnel(pair[1], "203.0.113.7", 443, "com.example.app", "127.0.0.1:9", relay::Log::FAILURES);
    CHECK(read_n(pair[0], 1).empty() && logged("no address accepted a connection"));
    close(pair[0]);

    // The listener: a random loopback address, kept while the proxy stays the same, and no service to
    // someone who connects to it directly.
    const std::string at = relay::start(10001, "com.example.app", "127.0.0.1:9", relay::Log::OFF);
    CHECK(at.rfind("127.", 0) == 0 && at.rfind("127.0.0.1:", 0) != 0);
    CHECK(relay::start(10001, "com.example.app", "127.0.0.1:9", relay::Log::ALL) == at);
    std::string error;
    int fd = net::connect_proxy(at, net::deadline_in(2000), &error);
    CHECK(fd >= 0);
    put(fd, full);
    CHECK(read_n(fd, 1).empty());
    close(fd);
    const std::string other = relay::start(10001, "com.example.app", "127.0.0.1:10", relay::Log::OFF);
    CHECK(!other.empty() && other != at && net::connect_proxy(at, net::deadline_in(2000), &error) < 0);
    relay::stop(10001);
    relay::stop(10001);
    CHECK(net::connect_proxy(other, net::deadline_in(2000), &error) < 0);

    // A name the app chose never leads to this phone's own services; the configured proxy may.
    const int own = socket(AF_INET6, SOCK_STREAM, 0);
    const int off = 0;
    sockaddr_in6 any{};
    any.sin6_family = AF_INET6;
    socklen_t any_len = sizeof(any);
    CHECK(setsockopt(own, IPPROTO_IPV6, IPV6_V6ONLY, &off, sizeof(off)) == 0 &&
          bind(own, reinterpret_cast<sockaddr*>(&any), sizeof(any)) == 0 && listen(own, 8) == 0 &&
          getsockname(own, reinterpret_cast<sockaddr*>(&any), &any_len) == 0);
    const uint16_t port = ntohs(any.sin6_port);
    for (const char* host : {"localhost", "127.0.0.1", "127.1.2.3", "0.0.0.0", "0", "::", "::1", "::ffff:127.0.0.1", "::ffff:0.0.0.0"})
        CHECK(net::connect_to(host, port, net::deadline_in(2000), &error) < 0);
    fd = net::connect_proxy("127.0.0.1:" + std::to_string(port), net::deadline_in(2000), &error);
    CHECK(fd >= 0);
    close(fd);
    close(own);

    printf("test_relay: %d checks passed\n", checks);
    return 0;
}
