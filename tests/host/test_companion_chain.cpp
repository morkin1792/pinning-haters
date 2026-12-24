// SPDX-License-Identifier: GPL-3.0-or-later
// Host-side test for the companion's fetch of real chains: which failures are remembered and for how
// long, that one server is not fetched twice at the same time, and that a server which wants a client
// certificate still gives its own. The servers are played by a CONNECT proxy in this process, TLS by a
// stand-in libssl.so (companion_chain/ssl.c).
//   test_companion_chain <directory with the stand-ins>
#include "companion_chain.cpp"

#include <netinet/in.h>
#include <stdarg.h>
#include <sys/socket.h>

#include <atomic>
#include <thread>

namespace ph {
void note(const char*, ...) {}
}  // namespace ph

static std::atomic<time_t> g_now{1000000};
extern "C" time_t time(time_t* out) noexcept {
    if (out) *out = g_now;
    return g_now;
}

#define CHECK(cond)                                                          \
    do {                                                                     \
        if (!(cond)) {                                                       \
            fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond); \
            exit(1);                                                         \
        }                                                                    \
    } while (0)

// What the servers do: 'C' and 'M' as in ssl.c, 'F' hangs up after the connection was made, '-' cannot
// be reached (the proxy says so). A small letter does the same after a wait.
static std::atomic<char> g_behaviour{'C'};
static std::atomic<int> g_requests{0};
constexpr int WAIT_MS = 1100;  // over SLOW_MS

static void serve_one(int c) {
    std::string head;
    char ch;
    while (head.find("\r\n\r\n") == std::string::npos && read(c, &ch, 1) == 1) head += ch;
    char kind = g_behaviour;
    g_requests++;
    if (kind == '_' || kind >= 'a') {
        usleep(WAIT_MS * 1000);
        kind = kind == '_' ? '-' : static_cast<char>(kind - 'a' + 'A');
    }
    const std::string answer = kind == '-' ? "HTTP/1.1 502 Bad Gateway\r\n\r\n" : std::string("HTTP/1.1 200 OK\r\n\r\n") + kind;
    (void)!write(c, answer.data(), answer.size());
    const linger hang_up{1, 0};
    if (kind != 'C') shutdown(c, SHUT_WR), usleep(20000), setsockopt(c, SOL_SOCKET, SO_LINGER, &hang_up, sizeof(hang_up));
    close(c);
}

static std::string g_proxy;
static bool chain(const char* host) { return !ph::chain::chain_for(host, 443, g_proxy).empty(); }
// Asks for the chain of `host` while servers behave like `kind`: does an answer come, and was a server asked?
static bool chain(const char* host, char kind, bool* asked) {
    g_behaviour = kind;
    const int before = g_requests;
    const bool got = chain(host);
    *asked = g_requests != before;
    return got;
}

int main(int argc, char** argv) {
    if (argc != 2) return fprintf(stderr, "usage: %s <build directory>\n", argv[0]), 2;
    // Loaded by path first: the companion's dlopen("libssl.so") then finds them by that name.
    for (const char* name : {"libssl.so", "libcrypto.so"}) CHECK(dlopen((std::string(argv[1]) + "/" + name).c_str(), RTLD_NOW));
    const int listener = socket(AF_INET, SOCK_STREAM, 0);
    sockaddr_in at{};
    at.sin_family = AF_INET;
    at.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    socklen_t size = sizeof(at);
    CHECK(bind(listener, reinterpret_cast<sockaddr*>(&at), size) == 0 && listen(listener, 8) == 0);
    CHECK(getsockname(listener, reinterpret_cast<sockaddr*>(&at), &size) == 0);
    g_proxy = "127.0.0.1:" + std::to_string(ntohs(at.sin_port));
    std::thread([listener] {
        for (;;) std::thread(serve_one, accept(listener, nullptr, nullptr)).detach();
    }).detach();

    bool asked;
    CHECK(chain("good.example", 'C', &asked) && asked);
    CHECK(chain("good.example", 'F', &asked) && !asked);  // remembered
    g_now += 3601;
    CHECK(chain("good.example", 'C', &asked) && asked);   // for an hour
    g_now -= 100000;
    CHECK(chain("good.example", 'C', &asked) && asked);   // a clock set back does not make it longer

    // The certificates came before the server gave up on us, and hanging up on us does not end the process.
    CHECK(chain("client-certificate.example", 'M', &asked) && asked);

    // A failure is remembered for 10 s, also the second time when it came quickly.
    for (int i = 0; i < 3; i++) {
        CHECK(!chain("broken.example", 'F', &asked) && asked);
        g_now += 9;
        CHECK(!chain("broken.example", 'C', &asked) && !asked);
        g_now += 1;
    }
    CHECK(chain("broken.example", 'C', &asked) && asked);

    // A slow one the same, but the server that made the app wait twice is left alone for two minutes.
    CHECK(!chain("slow.example", 'f', &asked) && asked);
    g_now += 10;
    CHECK(!chain("slow.example", 'f', &asked) && asked);
    g_now += 119;
    CHECK(!chain("slow.example", 'C', &asked) && !asked);
    g_now += 1;
    CHECK(chain("slow.example", 'C', &asked) && asked);

    // Failures that cost no time, or where the server was reached, never stop the fetches for the others...
    for (const char* host : {"no1.example", "no2.example", "no3.example", "no4.example"}) CHECK(!chain(host, '-', &asked) && asked);
    for (const char* host : {"late1.example", "late2.example", "late3.example"}) CHECK(!chain(host, 'f', &asked) && asked);
    // ...three in a row that were waited for and not reached do, for two minutes.
    for (const char* host : {"away1.example", "away2.example", "away3.example"}) CHECK(!chain(host, '_', &asked) && asked);
    CHECK(!chain("new.example", 'C', &asked) && !asked);
    CHECK(chain("slow.example", 'F', &asked) && !asked);  // known chains are still given
    g_now += 120;
    CHECK(chain("new.example", 'C', &asked) && asked);

    // Two servers at the same time take no longer than one, and a question about a server that is being
    // fetched waits for that answer, good or bad.
    for (const char kind : {'c', 'f'}) {
        const std::string one = std::string("one-") + kind, two = std::string("two-") + kind;
        g_behaviour = kind;
        const int before = g_requests;
        const long started = ph::net::deadline_in(0);
        ph::chain::prefetch(one, 443, g_proxy);
        ph::chain::prefetch(two, 443, g_proxy);
        while (g_requests != before + 2) usleep(1000);
        bool other = false;
        std::thread second_process([&] { other = chain(one.c_str()); });
        const bool got_one = chain(one.c_str()), got_two = chain(two.c_str());
        second_process.join();
        const bool good = kind == 'c';
        CHECK(got_one == good && got_two == good && other == good && g_requests == before + 2);
        CHECK(ph::net::deadline_in(0) - started < 2 * WAIT_MS);
    }
    puts("test_companion_chain: passed");
    return 0;
}
