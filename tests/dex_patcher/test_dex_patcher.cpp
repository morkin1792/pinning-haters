// SPDX-License-Identifier: GPL-3.0-or-later
// Host-side unit test for the DEX parser and patcher. Runs on a d8-built fixture; no device needed.
#include <assert.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <zlib.h>

#include <vector>

#include "dex/dex_parser.h"
#include "dex/dex_patcher.h"
#include "hooks/targets.h"

using namespace ph;
using namespace ph::dex;

static std::vector<uint8_t> read_file(const char* path) {
    FILE* f = fopen(path, "rb");
    if (!f) {
        perror(path);
        exit(2);
    }
    std::vector<uint8_t> data;
    uint8_t buf[65536];
    size_t n;
    while ((n = fread(buf, 1, sizeof(buf), f)) > 0) data.insert(data.end(), buf, buf + n);
    fclose(f);
    return data;
}

static uint32_t header_checksum_of(const std::vector<uint8_t>& dex) {
    return adler32(adler32(0, Z_NULL, 0), dex.data() + NON_SUM, static_cast<uInt>(dex.size() - NON_SUM));
}

// Locates the code item of a target in a (possibly patched) buffer so the test can look at bytes.
static const CodeItem* find_code(const View& v, const JavaTarget& t) {
    const int32_t cs = v.find_string(t.class_descriptor);
    const int32_t ti = v.find_type(static_cast<uint32_t>(cs));
    const ClassDef* cd = v.find_class_def(static_cast<uint32_t>(ti));
    const int32_t ns = v.find_string(t.method_name);
    const CodeItem* found = nullptr;
    for_each_method(v, *cd, [&](const EncodedMethod& m) {
        const MethodId* id = v.method_id(m.method_idx);
        if (id->name_idx == static_cast<uint32_t>(ns) && v.proto_matches(id->proto_idx, t.method_signature)) {
            found = v.at<CodeItem>(m.code_off);
            return false;
        }
        return true;
    });
    return found;
}

static int checks = 0;
#define CHECK(cond)                                                                        \
    do {                                                                                   \
        checks++;                                                                          \
        if (!(cond)) {                                                                     \
            fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond);               \
            return 1;                                                                      \
        }                                                                                  \
    } while (0)

int main(int argc, char** argv) {
    if (argc < 3) {
        fprintf(stderr, "usage: %s classes.dex patched.dex\n", argv[0]);
        return 2;
    }
    const std::vector<uint8_t> original = read_file(argv[1]);
    std::vector<uint8_t> patched = original;

    View v;
    CHECK(open(patched.data(), patched.size(), &v));
    CHECK(v.version >= 35 && v.version <= 41);
    // d8 wrote a correct checksum, so the adler32 trick has something real to preserve.
    CHECK(header_checksum_of(original) == v.hdr->checksum);

    // 1. The production table against the fixture: every OkHttp overload patches; hostname
    //    targets patch (the gate is the hook manager's job, not the patcher's); Apache is absent.
    //    Looking without writing finds the same methods and changes nothing.
    int okhttp_ok = 0, hostname_ok = 0, absent = 0, reporter_ok = 0, cronet_ok = 0, chromium_ok = 0, bouncy_ok = 0;
    for (size_t i = 0; i < kJavaTargetCount; i++) {
        const JavaTarget& t = kJavaTargets[i];
        const std::vector<uint8_t> before = patched;
        const TargetMatch look = match_target(v, t, false);
        CHECK(look.patched == 0 && patched == before);
        const TargetMatch m = match_target(v, t, true);
        CHECK(m.classes == look.classes && m.methods == look.methods && m.result == look.result);
        CHECK(m.patched == m.methods);
        CHECK((patched != before) == (m.patched > 0));
        const bool present = m.classes > 0;
        const PatchResult r = m.result;
        if (t.surface == SurfaceId::OKHTTP_PINNER) {
            CHECK(present);
            CHECK(r == PatchResult::OK);
            okhttp_ok += m.patched;
        } else if (!t.class_descriptor && t.surface == SurfaceId::BUNDLED_TLS) {
            CHECK(r == PatchResult::OK);
            bouncy_ok += m.patched;
        } else if (!t.class_descriptor || strstr(t.class_descriptor, "okhttp3/internal/tls")) {
            CHECK(present);
            CHECK(r == PatchResult::OK);
            hostname_ok += m.patched;
        } else if (t.surface == SurfaceId::CERT_TRANSPARENCY) {
            CHECK(present == (strstr(t.class_descriptor, "appmattus") != nullptr));
            CHECK(r == (present ? PatchResult::OK : PatchResult::CLASS_ABSENT));
        } else if (t.surface == SurfaceId::BUNDLED_TLS) {
            // bundled Conscrypt rows: only org.conscrypt.ConscryptEngine is in the fixture
            const bool in_fixture = strcmp(t.class_descriptor, "Lorg/conscrypt/ConscryptEngine;") == 0;
            CHECK(present == in_fixture);
            CHECK(r == (in_fixture ? PatchResult::OK : PatchResult::CLASS_ABSENT));
        } else if (t.surface == SurfaceId::CRONET_PINS) {
            CHECK(present);
            CHECK(r == PatchResult::OK);
            cronet_ok += m.patched;
        } else if (t.surface == SurfaceId::PIN_REPORTING) {
            CHECK(present);
            CHECK(r == PatchResult::OK);
            reporter_ok++;
        } else if (t.surface == SurfaceId::DART_PINNING) {
            CHECK(present);
            CHECK(r == PatchResult::OK);
        } else if (t.surface == SurfaceId::RUST_TLS) {
            CHECK(m.patched == 1);
        } else if (t.surface == SurfaceId::CHROMIUM) {
            CHECK(m.classes == 3);  // both rows name AndroidNetworkLibrary; it is there under three packages
            chromium_ok += m.patched;
            // the 3-argument overload is absent from the fixture: class present, method absent
            CHECK(r == (strstr(t.method_signature, "[B[B)") ? PatchResult::OK : PatchResult::METHOD_ABSENT));
        } else {
            CHECK(!present);
            CHECK(r == PatchResult::CLASS_ABSENT);
            absent++;
        }
    }
    CHECK(okhttp_ok == 6);  // four okhttp3 overloads, two com.squareup.okhttp
    CHECK(hostname_ok == 4);  // OkHostnameVerifier's two overloads, a.c and its nested lambda-like class
    CHECK(bouncy_ok == 2);    // a.e.a's two overloads, one per BouncyCastle API; not the unrelated third
    CHECK(absent == 3);  // Apache: not in the fixture
    CHECK(cronet_ok == 4);    // org.chromium and its copy in com.vendor.chromium
    CHECK(chromium_ok == 3);  // the same two, and the folded shape in folded.net
    CHECK(reporter_ok == 1);

    // 1b. The interceptor pass-through: bytes are the 11-unit template with the DEX's own method ids
    //     and the register that holds `chain`, then nops.
    {
        const JavaTarget* ct = nullptr;
        for (size_t i = 0; i < kJavaTargetCount; i++)
            if (kJavaTargets[i].replacement == ReplacementKind::INTERCEPTOR_PROCEED &&
                strstr(kJavaTargets[i].class_descriptor, "appmattus"))
                ct = &kJavaTargets[i];
        CHECK(ct != nullptr);
        View vo0;
        CHECK(open(original.data(), original.size(), &vo0));
        const CodeItem* before = find_code(vo0, *ct);
        CHECK(before && before->ins_size == 2 && before->outs_size >= 2 && before->registers_size > 2);
        CHECK(patch_target(v, *ct) == PatchResult::OK);
        const int32_t req = v.find_method("Lokhttp3/Interceptor$Chain;", "request", "()Lokhttp3/Request;");
        const int32_t pro = v.find_method("Lokhttp3/Interceptor$Chain;", "proceed", "(Lokhttp3/Request;)Lokhttp3/Response;");
        CHECK(req >= 0 && pro >= 0 && req != pro);
        const CodeItem* after = find_code(v, *ct);
        const uint16_t* insns = insns_of(after);
        const uint16_t chain = static_cast<uint16_t>(after->registers_size - after->ins_size + 1);
        const uint16_t expect[INTERCEPTOR_PROCEED_UNITS] = {
            0x0008, chain, 0x0178, static_cast<uint16_t>(req), 0, 0x010c, 0x0278, static_cast<uint16_t>(pro), 0, 0x000c, 0x0011};
        for (size_t u = 0; u < INTERCEPTOR_PROCEED_UNITS; u++) CHECK(insns[u] == expect[u]);
        for (size_t u = INTERCEPTOR_PROCEED_UNITS; u < after->insns_size; u++) CHECK(insns[u] == OP_NOP);
        CHECK(after->insns_size == before->insns_size && after->outs_size == before->outs_size);
        // The resolver must not match a method the DEX merely names differently.
        CHECK(v.find_method("Lokhttp3/Interceptor$Chain;", "proceed", "()Lokhttp3/Response;") < 0);
        CHECK(v.find_method("Lokhttp3/Nope;", "request", "()Lokhttp3/Request;") < 0);
        // A DEX without the Chain methods reports NO_CALLEE rather than writing garbage.
        const JavaTarget bogus{"Lfixture/Extra;", "flag", "(Ljava/lang/String;)Z", ReplacementKind::INTERCEPTOR_PROCEED,
                               Tier::MAX, SurfaceId::CERT_TRANSPARENCY, "test"};
        CHECK(patch_target(v, bogus) != PatchResult::OK);
    }

    // 1c. CHROMIUM_TRUST_LEAF: const/4 v0; aget-object v0, p0, v0; addTestRoot(v0); inner(p0..p4);
    //     move-result-object v0; return-object v0 — with the inner verifier found by proto among
    //     *static* methods only (the fixture has an instance method with the same proto).
    {
        const JavaTarget* cr = nullptr;
        for (size_t i = 0; i < kJavaTargetCount; i++)
            if (kJavaTargets[i].replacement == ReplacementKind::CHROMIUM_TRUST_LEAF && strstr(kJavaTargets[i].method_signature, "[B[B)"))
                cr = &kJavaTargets[i];
        CHECK(cr != nullptr);
        View vo0;
        CHECK(open(original.data(), original.size(), &vo0));
        const CodeItem* before = find_code(vo0, *cr);
        CHECK(before && before->ins_size == 5 && before->outs_size >= 5 && before->registers_size >= 6);
        const int32_t add_root = v.find_method("Lorg/chromium/net/AndroidNetworkLibrary;", "addTestRootCertificate", "([B)V");
        const int32_t inner = v.find_static_method_by_proto(cr->method_signature, "Lorg/chromium/net/AndroidNetworkLibrary;");
        const int32_t x509 = v.find_method("Lorg/chromium/net/X509Util;", "verifyServerCertificates", cr->method_signature);
        const int32_t instance = v.find_method("Lorg/chromium/net/X509Util$CertificateVerifier;", "verifyServerCertificates", cr->method_signature);
        CHECK(add_root >= 0 && inner >= 0 && x509 >= 0 && instance >= 0);
        CHECK(inner == x509 && inner != instance);
        CHECK(v.method_is_static(static_cast<uint32_t>(x509)) && !v.method_is_static(static_cast<uint32_t>(instance)));
        const CodeItem* after = find_code(v, *cr);
        const uint16_t* insns = insns_of(after);
        const uint16_t p0 = static_cast<uint16_t>(after->registers_size - after->ins_size);
        const uint16_t expect[11] = {0x0012, 0x0046, p0, 0x0177, static_cast<uint16_t>(add_root), 0,
                                     0x0577, static_cast<uint16_t>(inner), p0, 0x000c, 0x0011};
        for (size_t u = 0; u < 11; u++) CHECK(insns[u] == expect[u]);
        for (size_t u = 11; u < after->insns_size; u++) CHECK(insns[u] == OP_NOP);

        // The no-free-local shape R8 produces on the real WebView: registers == ins == 5. The last
        // parameter (sctList) is the scratch register and is re-nulled before the inner call.
        alignas(4) uint8_t raw[sizeof(CodeItem) + 2 * 20] = {};
        auto* ci = reinterpret_cast<CodeItem*>(raw);
        ci->registers_size = 5; ci->ins_size = 5; ci->outs_size = 5; ci->insns_size = 20;
        CHECK(patch_code_item_chromium(ci, sizeof(raw), 7, 9, /*last_param_droppable=*/false) == PatchResult::NO_REGISTERS);
        CHECK(patch_code_item_chromium(ci, sizeof(raw), 7, 9, true) == PatchResult::OK);
        const uint16_t expect_b[12] = {0x0412, 0x0446, 0x0400, 0x0177, 7, 4, 0x0412, 0x0577, 9, 0, 0x000c, 0x0011};
        for (size_t u = 0; u < 12; u++) CHECK(insns_of(ci)[u] == expect_b[u]);
        for (size_t u = 12; u < 20; u++) CHECK(insns_of(ci)[u] == OP_NOP);
        // Exactly 12 units with one try block: no tail, the try parks on the first const/4.
        {
            alignas(4) uint8_t tight[sizeof(CodeItem) + 2 * 12 + 8 + 8] = {};
            auto* tc = reinterpret_cast<CodeItem*>(tight);
            tc->registers_size = 5; tc->ins_size = 5; tc->outs_size = 5; tc->insns_size = 12; tc->tries_size = 1;
            auto* tr = reinterpret_cast<TryItem*>(tight + sizeof(CodeItem) + 24);
            tr->start_addr = 0; tr->insn_count = 5; tr->handler_off = 1;
            uint8_t* hl = tight + sizeof(CodeItem) + 24 + 8;
            hl[0] = 1; hl[1] = 0; hl[2] = 5;  // one handler list: catch-all at address 5 (inside the template)
            CHECK(patch_code_item_chromium(tc, sizeof(tight), 7, 9, true) == PatchResult::OK);
            CHECK(tr->start_addr == 0 && tr->insn_count == 1);
            CHECK(hl[2] == 0);  // catch-all repointed at the first safe slot
            tc->tries_size = 5;  // more tries than safe slots and no tail → refused
            CHECK(patch_code_item_chromium(tc, sizeof(tight), 7, 9, true) == PatchResult::TOO_SMALL);
        }
        // Too many parameters for a 4-bit scratch register.
        ci->registers_size = 17; ci->ins_size = 17; ci->outs_size = 17;
        CHECK(patch_code_item_chromium(ci, sizeof(raw), 7, 9, true) == PatchResult::NO_REGISTERS);
    }

    // 1c, folded shape: the static verifier is gone, so the program fetches the test verifier from its
    // holder and calls that: const/4 s; aget-object s, p0, s; addTestRoot(s); sget-object s, TEST;
    // s.get(); move-result-object s; s.verify(p0..p4); move-result-object s; return-object s.
    JavaTarget folded{"Lfolded/net/AndroidNetworkLibrary;", "verifyServerCertificates",
                      "([[BLjava/lang/String;Ljava/lang/String;[B[B)Lfolded/net/AndroidCertVerifyResult;",
                      ReplacementKind::CHROMIUM_TRUST_LEAF, Tier::MAX, SurfaceId::CHROMIUM, "test"};
    {
        const char* holder = "Lfolded/net/TestRoots$Holder;";
        const int32_t add_root = v.find_method(folded.class_descriptor, "addTestRootCertificate", "([B)V");
        const int32_t system = v.find_field("Lfolded/net/TestRoots;", "SYSTEM", holder);
        const int32_t test = v.find_field("Lfolded/net/TestRoots;", "TEST", holder);
        const int32_t get = v.find_method(holder, "get", "()Lfolded/net/TestRoots$Verifier;");
        const int32_t verify = v.find_method("Lfolded/net/TestRoots$Verifier;", "verify", folded.method_signature);
        CHECK(add_root >= 0 && system >= 0 && test >= 0 && get >= 0 && verify >= 0);
        const CodeItem* after = find_code(v, folded);
        const uint16_t* insns = insns_of(after);
        const uint16_t s = static_cast<uint16_t>(after->registers_size - after->ins_size - 1);
        const uint16_t expect[CHROMIUM_TRUST_LEAF_MAX_UNITS] = {
            static_cast<uint16_t>(0x0012 | s << 8), static_cast<uint16_t>(0x0046 | s << 8), static_cast<uint16_t>((s + 1) | s << 8),
            0x0177, static_cast<uint16_t>(add_root), s,
            static_cast<uint16_t>(0x0062 | s << 8), static_cast<uint16_t>(test),
            0x0174, static_cast<uint16_t>(get), s, static_cast<uint16_t>(0x000c | s << 8),
            0x0674, static_cast<uint16_t>(verify), s, static_cast<uint16_t>(0x000c | s << 8), static_cast<uint16_t>(0x0011 | s << 8)};
        for (size_t u = 0; u < after->insns_size; u++)
            CHECK(insns[u] == (u < CHROMIUM_TRUST_LEAF_MAX_UNITS ? expect[u] : OP_NOP));

        // A body that knows one verifier only does not say which roots it has: left alone.
        std::vector<uint8_t> copy = original;
        View vc;
        CHECK(open(copy.data(), copy.size(), &vc));
        const CodeItem* code = find_code(vc, folded);
        auto* units = const_cast<uint16_t*>(insns_of(code));
        int turned = 0;
        for (size_t i = 0; i + 1 < code->insns_size; i += insn_units(units + i, code->insns_size - i))
            if ((units[i] & 0xff) == OPCODE_SGET_OBJECT && units[i + 1] == test) units[i + 1] = static_cast<uint16_t>(system), turned++;
        CHECK(turned == 2);
        const std::vector<uint16_t> one_verifier(units, units + code->insns_size);
        const TargetMatch m = match_target(vc, folded, true);  // a package may differ, so the others match too
        CHECK(m.methods == 3 && m.patched == 2);
        CHECK(memcmp(units, one_verifier.data(), one_verifier.size() * sizeof(uint16_t)) == 0);

        // Room for the object: a local before the parameters and an outgoing register for it.
        alignas(4) uint8_t raw[sizeof(CodeItem) + 2 * 20] = {};
        auto* ci = reinterpret_cast<CodeItem*>(raw);
        const ChromiumHolder h{3, 4};
        ci->registers_size = 6; ci->ins_size = 5; ci->outs_size = 5; ci->insns_size = 20;
        CHECK(patch_code_item_chromium(ci, sizeof(raw), 7, 9, false, &h) == PatchResult::NO_REGISTERS);
        ci->registers_size = 5; ci->outs_size = 6;
        CHECK(patch_code_item_chromium(ci, sizeof(raw), 7, 9, true, &h) == PatchResult::NO_REGISTERS);
        ci->registers_size = 6; ci->insns_size = 16;
        CHECK(patch_code_item_chromium(ci, sizeof(raw), 7, 9, false, &h) == PatchResult::TOO_SMALL);
        ci->insns_size = 17;
        CHECK(patch_code_item_chromium(ci, sizeof(raw), 7, 9, false, &h) == PatchResult::OK);
    }

    // 1d. Matching without the package or the class name. Everything below ran in section 1.
    {
        const auto units = [&](const View& view, const char* cls, const char* name, const char* sig) {
            const JavaTarget t{cls, name, sig, ReplacementKind::RETURN_TRUE, Tier::MAX, SurfaceId::OKHTTP_PINNER, "test"};
            const CodeItem* code = find_code(view, t);
            return std::vector<uint16_t>(insns_of(code), insns_of(code) + code->insns_size);
        };
        View vo0;
        CHECK(open(original.data(), original.size(), &vo0));
        const char* session = "(Ljava/lang/String;Ljavax/net/ssl/SSLSession;)Z";
        // A minified HostnameVerifier is found by the platform's method alone.
        CHECK(units(v, "La/c;", "verify", session)[0] == CONST4_V0_1_UNIT);
        CHECK(units(v, "La/c$a;", "verify", session)[0] == CONST4_V0_1_UNIT);
        // Same name, other shape: left alone. So is a class that only inherits the method.
        const char* strings = "(Ljava/lang/String;Ljava/lang/String;)Z";
        CHECK(units(v, "La/c;", "verify", strings) == units(vo0, "La/c;", "verify", strings));

        // The relocated verifier calls the inner verifier and the test root of its own package.
        const char* sig = "([[BLjava/lang/String;Ljava/lang/String;[B[B)Lcom/vendor/chromium/net/AndroidCertVerifyResult;";
        const char* cls = "Lcom/vendor/chromium/net/AndroidNetworkLibrary;";
        const int32_t add_root = v.find_method(cls, "addTestRootCertificate", "([B)V");
        const int32_t inner = v.find_method("Lcom/vendor/chromium/net/X509Util;", "verifyServerCertificates", sig);
        CHECK(add_root >= 0 && inner >= 0);
        const std::vector<uint16_t> code = units(v, cls, "verifyServerCertificates", sig);
        CHECK(code[4] == static_cast<uint16_t>(add_root) && code[7] == static_cast<uint16_t>(inner));
        // The inner verifier has the target's method name and shape, but it is another class.
        const char* x509 = "Lcom/vendor/chromium/net/X509Util;";
        CHECK(units(v, x509, "verifyServerCertificates", sig) == units(vo0, x509, "verifyServerCertificates", sig));
        // Only a package may differ: not the simple name, and not a platform type.
        const JavaTarget other_name{"Lorg/chromium/net/NetworkLibrary;", "verifyServerCertificates", sig,
                                    ReplacementKind::RETURN_VOID, Tier::MAX, SurfaceId::CHROMIUM, "test"};
        CHECK(match_target(v, other_name, false).classes == 0);
        const JavaTarget other_list{"Lokhttp3/CertificatePinner;", "check", "(Ljava/lang/String;Ljava/other/List;)V",
                                    ReplacementKind::RETURN_VOID, Tier::MAX, SurfaceId::OKHTTP_PINNER, "test"};
        CHECK(match_target(v, other_list, false).result == PatchResult::METHOD_ABSENT);
    }

    // 1e. RETURN_OK_RESULT: `return new VerificationResult(StatusCode.Ok, null)`, with this DEX's own ids.
    {
        const JavaTarget* t = nullptr;
        for (size_t i = 0; i < kJavaTargetCount; i++)
            if (kJavaTargets[i].replacement == ReplacementKind::RETURN_OK_RESULT) t = &kJavaTargets[i];
        CHECK(t != nullptr);
        const char* result = "Lorg/rustls/platformverifier/VerificationResult;";
        const char* status = "Lorg/rustls/platformverifier/StatusCode;";
        const int32_t type = v.find_type(static_cast<uint32_t>(v.find_string(result)));
        const int32_t field = v.find_field(status, "Ok", status);
        const int32_t ctor = v.find_method(result, "<init>", t->result_ctor);
        CHECK(type >= 0 && field >= 0 && ctor >= 0);
        CHECK(field != v.find_field(status, "Revoked", status));
        CHECK(v.find_field(status, "Ok", result) < 0 && v.find_field(status, "Nope", status) < 0);
        const CodeItem* after = find_code(v, *t);
        const uint16_t expect[RETURN_OK_RESULT_UNITS] = {
            0x0022, static_cast<uint16_t>(type), 0x0162, static_cast<uint16_t>(field), 0x0212, 0x0376, static_cast<uint16_t>(ctor), 0, 0x0011};
        for (size_t u = 0; u < after->insns_size; u++)
            CHECK(insns_of(after)[u] == (u < RETURN_OK_RESULT_UNITS ? expect[u] : OP_NOP));
        // A constructor or a status this DEX does not have leaves the method as it is.
        for (int which = 0; which < 2; which++) {
            JavaTarget bad = *t;
            if (which) bad.ok_status = "Fine";
            else bad.result_ctor = "(Lorg/rustls/platformverifier/StatusCode;I)V";
            std::vector<uint8_t> copy = original;
            View vc;
            CHECK(open(copy.data(), copy.size(), &vc));
            CHECK(patch_target(vc, bad) == PatchResult::NO_CALLEE && copy == original);
        }
    }

    // 1f. String anchors. The named rows above already patched every okhttp pinner in the fixture,
    //     so the anchor finds exactly the minified stand-in a.b.a(String, List) and leaves the two
    //     decoys that carry the same string in other shapes (a value-returning method, a void one
    //     whose first parameter is an int).
    {
        CHECK(kAnchorTargetCount == 2);
        const JavaTarget a{"La/b;", "a", "(Ljava/lang/String;Ljava/util/List;)V", ReplacementKind::RETURN_VOID, Tier::MAX,
                           SurfaceId::OKHTTP_PINNER, "test"};
        const JavaTarget b{"La/b;", "b", "(Ljava/lang/String;)Ljava/lang/String;", ReplacementKind::RETURN_VOID, Tier::MAX,
                           SurfaceId::OKHTTP_PINNER, "test"};
        const JavaTarget c{"La/b;", "c", "(I)V", ReplacementKind::RETURN_VOID, Tier::MAX, SurfaceId::OKHTTP_PINNER, "test"};
        const CodeItem* a_code = find_code(v, a);
        const CodeItem* b_code = find_code(v, b);
        const CodeItem* c_code = find_code(v, c);
        CHECK(a_code && b_code && c_code);
        CHECK(insns_of(a_code)[0] != RETURN_VOID_UNIT);
        const std::vector<uint16_t> b_before(insns_of(b_code), insns_of(b_code) + b_code->insns_size);
        const std::vector<uint16_t> c_before(insns_of(c_code), insns_of(c_code) + c_code->insns_size);
        CHECK(patch_anchored(v, kAnchorTargets[0]) == 1);
        CHECK(insns_of(a_code)[0] == RETURN_VOID_UNIT);
        for (size_t u = 1; u < a_code->insns_size; u++) CHECK(insns_of(a_code)[u] == OP_NOP);
        CHECK(memcmp(insns_of(b_code), b_before.data(), b_before.size() * sizeof(uint16_t)) == 0);
        CHECK(memcmp(insns_of(c_code), c_before.data(), c_before.size() * sizeof(uint16_t)) == 0);
        CHECK(patch_anchored(v, kAnchorTargets[0]) == 0);  // nothing left that loads the string in that shape
        // On the untouched DEX the anchor alone reaches the named pinners too: okhttp3's two
        // message-carrying overloads, OkHttp 2's, and the stand-in.
        std::vector<uint8_t> copy = original;
        View vc;
        CHECK(open(copy.data(), copy.size(), &vc));
        CHECK(patch_anchored(vc, kAnchorTargets[0]) == 4);
        const AnchorTarget none{"No such message anywhere", "Ljava/lang/String;", ReplacementKind::RETURN_VOID, Tier::MAX,
                                SurfaceId::OKHTTP_PINNER, "test"};
        CHECK(patch_anchored(vc, none) == 0);
        CHECK(anchor_present(vc, kAnchorTargets[0]) && !anchor_present(vc, none));
    }

    // 1g. DROP_CALL. The method that has both the message and the call loses the call, three units of
    //     it, and keeps every other instruction; a method with only one of the two is left alone.
    {
        const AnchorTarget& ktor = kAnchorTargets[1];
        CHECK(ktor.replacement == ReplacementKind::DROP_CALL && anchor_present(v, ktor));
        const char* chain = "([Ljava/security/cert/X509Certificate;Ljava/lang/String;)V";
        const JavaTarget d_a{"La/d;", "a", "([Ljava/security/cert/X509Certificate;Ljava/lang/String;)Ljava/lang/String;",
                             ReplacementKind::DROP_CALL, Tier::MAX, SurfaceId::BUNDLED_TLS, "test"};
        const JavaTarget d_b{"La/d;", "b", chain, ReplacementKind::DROP_CALL, Tier::MAX, SurfaceId::BUNDLED_TLS, "test"};
        const auto units = [](const CodeItem* c) { return std::vector<uint16_t>(insns_of(c), insns_of(c) + c->insns_size); };
        const int32_t callee = v.find_method(ktor.callee_class, ktor.callee_name, ktor.callee_signature);
        CHECK(callee >= 0);
        const std::vector<uint8_t> whole = patched;
        const std::vector<uint16_t> a_before = units(find_code(v, d_a)), b_before = units(find_code(v, d_b));
        CHECK(patch_anchored(v, ktor) == 1);
        const std::vector<uint16_t> a_after = units(find_code(v, d_a));
        size_t at = 0;
        while (at < a_before.size() && a_before[at] == a_after[at]) at++;
        CHECK(at + 3 <= a_before.size() && (a_before[at] & 0xff) == OPCODE_INVOKE_INTERFACE && a_before[at + 1] == callee);
        for (size_t u = 0; u < 3; u++) CHECK(a_after[at + u] == OP_NOP);
        for (size_t u = at + 3; u < a_after.size(); u++) CHECK(a_after[u] == a_before[u]);
        CHECK(units(find_code(v, d_b)) == b_before);
        size_t changed = 0;
        for (size_t i = 0; i < whole.size(); i++) changed += whole[i] != patched[i];
        CHECK(changed > 0 && changed <= 6);  // the three units and nothing else in the whole DEX
        CHECK(patch_anchored(v, ktor) == 0);

        // The /range form, which a method with many registers uses: same length, same index position.
        std::vector<uint8_t> copy = original;
        View vc;
        CHECK(open(copy.data(), copy.size(), &vc));
        uint16_t* insns = const_cast<uint16_t*>(insns_of(find_code(vc, d_a)));
        insns[at] = static_cast<uint16_t>((insns[at] & 0xff00) | OPCODE_INVOKE_INTERFACE_RANGE);
        CHECK(patch_anchored(vc, ktor) == 1 && insns[at] == OP_NOP && insns[at + 2] == OP_NOP);

        AnchorTarget other = ktor;
        other.callee_name = "checkClientTrusted";  // not referenced by this DEX
        CHECK(!anchor_present(vc, other) && patch_anchored(vc, other) == 0);
    }

    // 2. Bytes: return-void first, nop to insns_size, header fields untouched.
    View vo;
    CHECK(open(original.data(), original.size(), &vo));
    for (size_t i = 0; i < kJavaTargetCount; i++) {
        const JavaTarget& t = kJavaTargets[i];
        if (!t.class_descriptor || match_target(v, t, false).methods == 0 || t.replacement == ReplacementKind::INTERCEPTOR_PROCEED ||
            t.replacement == ReplacementKind::RETURN_OK_RESULT || t.replacement == ReplacementKind::CHROMIUM_TRUST_LEAF)
            continue;
        const CodeItem* before = find_code(vo, t);
        const CodeItem* after = find_code(v, t);
        CHECK(before && after);
        CHECK(after->insns_size == before->insns_size);
        CHECK(after->tries_size == before->tries_size);
        CHECK(after->registers_size == before->registers_size);
        CHECK(after->debug_info_off == before->debug_info_off);
        const uint16_t* insns = insns_of(after);
        size_t prefix;
        if (t.replacement == ReplacementKind::RETURN_VOID) {
            CHECK(insns[0] == RETURN_VOID_UNIT);
            prefix = 1;
        } else if (t.replacement == ReplacementKind::RETURN_THIS) {
            // return-object on the register holding `this`: the first of the incoming arguments.
            CHECK(after->ins_size >= 1);
            CHECK(insns[0] == unit_11x(OPCODE_RETURN_OBJECT, static_cast<uint8_t>(after->registers_size - after->ins_size)));
            prefix = 1;
        } else if (t.replacement == ReplacementKind::RETURN_FALSE) {
            CHECK(insns[0] == CONST4_V0_0_UNIT && insns[1] == RETURN_V0_UNIT);
            prefix = 2;
        } else {
            CHECK(insns[0] == CONST4_V0_1_UNIT && insns[1] == RETURN_V0_UNIT);
            prefix = 2;
        }
        for (size_t u = prefix; u < after->insns_size; u++) CHECK(insns[u] == OP_NOP);
    }
    // The List overload carries try/catch blocks and a packed-switch payload: nop-fill ran over
    // handler code and payload data without touching tries_size or the handlers.
    {
        const CodeItem* big = find_code(vo, kJavaTargets[0]);
        CHECK(big && big->tries_size > 0 && big->insns_size > 20);
    }
    CHECK(memcmp(patched.data(), original.data(), HEADER_SIZE_V35) == 0);
    // This is why the interception returns the pre-patch checksum instead of recomputing it.
    CHECK(header_checksum_of(patched) != v.hdr->checksum);

    // 3. The remaining replacement kinds and the failure paths.
    const JavaTarget false_t{"Lfixture/Extra;", "flag", "(Ljava/lang/String;)Z", ReplacementKind::RETURN_FALSE,
                             Tier::MAX, SurfaceId::OKHTTP_PINNER, "test"};
    CHECK(patch_target(v, false_t) == PatchResult::OK);
    CHECK(insns_of(find_code(v, false_t))[0] == CONST4_V0_0_UNIT);
    const JavaTarget abstract_t{"Lfixture/Extra;", "abstractCheck", "(Ljava/lang/String;)V", ReplacementKind::RETURN_VOID,
                                Tier::MAX, SurfaceId::OKHTTP_PINNER, "test"};
    CHECK(patch_target(v, abstract_t) == PatchResult::NO_CODE);
    const JavaTarget native_t{"Lfixture/Extra;", "nativeCheck", "(Ljava/lang/String;)I", ReplacementKind::RETURN_FALSE,
                              Tier::MAX, SurfaceId::OKHTTP_PINNER, "test"};
    CHECK(patch_target(v, native_t) == PatchResult::NO_CODE);
    const JavaTarget wrong_sig{"Lfixture/Extra;", "flag", "(I)Z", ReplacementKind::RETURN_FALSE, Tier::MAX,
                               SurfaceId::OKHTTP_PINNER, "test"};
    CHECK(patch_target(v, wrong_sig) == PatchResult::METHOD_ABSENT);
    const JavaTarget wrong_name{"Lfixture/Extra;", "nope", "(I)Z", ReplacementKind::RETURN_FALSE, Tier::MAX,
                                SurfaceId::OKHTTP_PINNER, "test"};
    CHECK(patch_target(v, wrong_name) == PatchResult::CLASS_ABSENT);  // nothing here defines Extra.nope
    const JavaTarget missing_class{"Lcom/nope/Nope;", "x", "()V", ReplacementKind::RETURN_VOID, Tier::MAX,
                                   SurfaceId::OKHTTP_PINNER, "test"};
    CHECK(patch_target(v, missing_class) == PatchResult::CLASS_ABSENT);
    // A class referenced but not defined here (java.lang.String is in the fixture's type_ids).
    const JavaTarget foreign{"Ljava/lang/String;", "length", "()I", ReplacementKind::RETURN_FALSE, Tier::MAX,
                             SurfaceId::OKHTTP_PINNER, "test"};
    CHECK(v.find_string("Ljava/lang/String;") >= 0);
    CHECK(patch_target(v, foreign) == PatchResult::CLASS_ABSENT);

    // 4. Garbage in must not crash: truncated copies and a corrupted header.
    for (size_t cut : {size_t{0x70}, original.size() / 4, original.size() / 2, original.size() - 1}) {
        std::vector<uint8_t> trunc(original.begin(), original.begin() + cut);
        View tv;
        if (!open(trunc.data(), trunc.size(), &tv)) continue;
        for (size_t i = 0; i < kJavaTargetCount; i++) patch_target(tv, kJavaTargets[i]);  // any result; no crash
        for (size_t i = 0; i < kAnchorTargetCount; i++) patch_anchored(tv, kAnchorTargets[i]);
    }
    {
        std::vector<uint8_t> bad = original;
        memset(bad.data() + 0x38, 0xff, 0x70 - 0x38);  // all table offsets/sizes → garbage
        View bv;
        if (open(bad.data(), bad.size(), &bv))
            for (size_t i = 0; i < kJavaTargetCount; i++) CHECK(patch_target(bv, kJavaTargets[i]) != PatchResult::OK);
        std::vector<uint8_t> notdex = original;
        notdex[0] = 'x';
        CHECK(!open(notdex.data(), notdex.size(), &bv));
    }

    // 5. patch_code_item guards.
    {
        alignas(4) uint8_t tiny[sizeof(CodeItem) + 2] = {};
        auto* ci = reinterpret_cast<CodeItem*>(tiny);
        ci->insns_size = 1;
        ci->registers_size = 0;
        CHECK(patch_code_item(ci, sizeof(tiny), ReplacementKind::RETURN_TRUE) == PatchResult::TOO_SMALL);
        ci->insns_size = 2;
        CHECK(patch_code_item(ci, sizeof(tiny), ReplacementKind::RETURN_TRUE) == PatchResult::MALFORMED);  // lies about size
        CHECK(patch_code_item(ci, sizeof(tiny) + 2, ReplacementKind::RETURN_TRUE) == PatchResult::NO_REGISTERS);
        ci->registers_size = 1;
        ci->insns_size = 1;
        CHECK(patch_code_item(ci, sizeof(tiny), ReplacementKind::RETURN_VOID) == PatchResult::OK);
        CHECK(insns_of(ci)[0] == RETURN_VOID_UNIT);
    }

    // 6. Try/handler relocation: for every patched method that had tries, each try now covers one
    //    unit of the nop tail (ascending) and no handler address points inside the template.
    {
        struct Case { const JavaTarget* t; size_t program; };
        const JavaTarget* ct = nullptr; const JavaTarget* cr = nullptr; const JavaTarget* ok = nullptr;
        for (size_t i = 0; i < kJavaTargetCount; i++) {
            if (kJavaTargets[i].replacement == ReplacementKind::INTERCEPTOR_PROCEED && strstr(kJavaTargets[i].class_descriptor, "appmattus")) ct = &kJavaTargets[i];
            if (kJavaTargets[i].replacement == ReplacementKind::CHROMIUM_TRUST_LEAF && strstr(kJavaTargets[i].method_signature, "[B[B)")) cr = &kJavaTargets[i];
            if (kJavaTargets[i].replacement == ReplacementKind::RETURN_OK_RESULT) ok = &kJavaTargets[i];
        }
        const Case cases[] = {{&kJavaTargets[0], 1}, {ct, INTERCEPTOR_PROCEED_UNITS}, {cr, 11}, {ok, RETURN_OK_RESULT_UNITS},
                              {&folded, CHROMIUM_TRUST_LEAF_MAX_UNITS}};
        int with_tries = 0;
        for (const Case& c : cases) {
            const CodeItem* ci = find_code(v, *c.t);
            CHECK(ci != nullptr);
            if (ci->tries_size == 0) continue;
            with_tries++;
            const auto* base = reinterpret_cast<const uint8_t*>(ci);
            size_t off = sizeof(CodeItem) + ci->insns_size * 2;
            if (ci->insns_size & 1) off += 2;
            const auto* tries = reinterpret_cast<const TryItem*>(base + off);
            uint32_t last = 0;
            for (uint16_t i = 0; i < ci->tries_size; i++) {
                // ascending, non-overlapping, and parked on something that cannot throw: either a
                // template instruction from the safe list or a nop on the tail
                CHECK(i == 0 || tries[i].start_addr >= last);
                last = tries[i].start_addr + tries[i].insn_count;
                CHECK(last <= ci->insns_size);
                const uint16_t op = insns_of(ci)[tries[i].start_addr] & 0xff;
                CHECK(op == OPCODE_CONST_4 || op == OPCODE_MOVE_RESULT_OBJECT || op == OPCODE_RETURN_OBJECT ||
                      op == OPCODE_RETURN_VOID || op == OPCODE_RETURN || op == OPCODE_MOVE_OBJECT_FROM16 || insns_of(ci)[tries[i].start_addr] == OP_NOP);
            }
            const uint8_t* p = base + off + ci->tries_size * sizeof(TryItem);
            const uint8_t* end = v.base + v.size;
            uint32_t list;
            CHECK(read_uleb128(&p, end, &list));
            for (uint32_t h = 0; h < list; h++) {
                int32_t count;
                CHECK(read_sleb128(&p, end, &count));
                const uint32_t pairs = count < 0 ? -count : count;
                for (uint32_t i = 0; i < pairs; i++) {
                    uint32_t type, addr;
                    CHECK(read_uleb128(&p, end, &type) && read_uleb128(&p, end, &addr));
                    CHECK(addr < ci->insns_size && (addr >= c.program || addr == 0 || addr == tries[0].start_addr));
                }
                if (count <= 0) {
                    uint32_t addr;
                    CHECK(read_uleb128(&p, end, &addr));
                    CHECK(addr < ci->insns_size && (addr >= c.program || addr == 0 || addr == tries[0].start_addr));
                }
            }
        }
        CHECK(with_tries == 5);  // every fixture method in this list carries a try block
    }

    FILE* out = fopen(argv[2], "wb");
    CHECK(out && fwrite(patched.data(), 1, patched.size(), out) == patched.size());
    fclose(out);
    printf("test_dex_patcher: %d checks passed; wrote %s\n", checks, argv[2]);
    return 0;
}
