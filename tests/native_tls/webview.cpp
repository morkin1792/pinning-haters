// SPDX-License-Identifier: GPL-3.0-or-later
// real_chain for WebView (tls/webview_cert.cpp): which certificates parsed by conscrypt are replaced by
// the real server's. OpenSSL's libcrypto stands in for Android's; the functions are the same.
#include "check.h"

#include <openssl/pem.h>
#include <openssl/x509.h>

#include <string>
#include <thread>

#include "hooks/hook_manager.h"
#include "tls/peer_chain.h"
#include "tls/tls_hooks.h"

static ph::tls::RealChain g_real, g_cas;
static bool g_chromium, g_reachable = true;
static int g_ca_questions;
static std::string g_asked;

namespace ph::tls {
const RealChain* real_chain_for(const char* host, uint16_t port) {
    g_asked = std::string(host) + ":" + std::to_string(port);
    return g_reachable ? &g_real : nullptr;
}
const RealChain* interception_cas() {
    g_ca_questions++;
    return &g_cas;
}
}  // namespace ph::tls
namespace ph::hooks {
bool library_loaded(const char*) { return g_chromium; }
}  // namespace ph::hooks

static std::string der(X509* x) {
    unsigned char* out = nullptr;
    const int n = i2d_X509(x, &out);
    CHECK(n > 0, "i2d_X509");
    std::string s(reinterpret_cast<char*>(out), static_cast<size_t>(n));
    OPENSSL_free(out);
    return s;
}

static std::string load(const std::string& path) {
    FILE* f = fopen(path.c_str(), "r");
    CHECK(f, "%s", path.c_str());
    X509* x = PEM_read_X509(f, nullptr, nullptr, nullptr);
    fclose(f);
    CHECK(x, "%s", path.c_str());
    std::string s = der(x);
    X509_free(x);
    return s;
}

// What CertificateFactory.generateCertificate does with these bytes.
static std::string parsed(const std::string& bytes) {
    BIO* bio = BIO_new_mem_buf(bytes.data(), static_cast<int>(bytes.size()));
    auto* x = static_cast<X509*>(ph::tls::conscrypt_d2i_x509_bio(bio, nullptr));
    BIO_free(bio);
    if (!x) return "";
    std::string s = der(x);
    X509_free(x);
    return s;
}

int main(int, char** argv) {
    // served.pem is self-signed, so it is its own CA: the proxy's leaf and the proxy's CA in one.
    const std::string other = load(argv[2]);
    const std::string served = load(std::string(argv[2]).replace(std::string(argv[2]).rfind("other"), 5, "served"));
    ph::tls::orig_conscrypt_d2i_x509_bio = reinterpret_cast<void*>(&d2i_X509_bio);
    g_real.ders = {other};
    g_cas.ders = {served};

    CHECK(parsed(served) == served && g_ca_questions == 0, "without a WebView nothing changes and nobody is asked");
    g_chromium = true;
    CHECK(parsed(other) == other && g_asked.empty(), "a certificate the proxy's CA did not issue stays");
    CHECK(parsed(served) == other && g_asked == "served.test:443", "the proxy's becomes the real one (%s)", g_asked.c_str());
    std::string elsewhere;
    std::thread([&] { elsewhere = parsed(served); }).join();
    CHECK(elsewhere == served, "Chromium's verifier threads see the proxy's");
    CHECK(parsed("not a certificate").empty(), "a parse failure is passed on");
    g_reachable = false;
    CHECK(parsed(served) == served, "no real chain: the proxy's stays");
    CHECK(g_ca_questions == 1, "the CAs are asked for once");
    printf("test_native_tls: WebView certificate ok (%s)\n", OpenSSL_version(OPENSSL_VERSION));
}
