# Backlog

Ideas that are understood well enough to write down and not yet scheduled. Each entry says what it
would give, what it would cost, and what has to be decided or found out first. Nothing here is a
promise. Things that are built and waiting for a device are in
[device-matrix.md](device-matrix.md#pending-checks), not here.

## 0. What a detector still sees: anonymous executable memory

Measured on 2026-12-19 with Duck Detector (nightly 2585caaf), the app's full report exported
untargeted twice and targeted twice: the only finding the module adds is **Memory: 2 high-risk
signals, "Anonymous executable code"**, the two text regions `hide.self_remap` re-mapped (ours,
about 420 KiB, and the Zygisk host's, about 1.2 MiB). Its function-hook scan (GOT and inline),
FD-backed code, loader visibility, Zygisk heuristics, mounts and threads come out the same as
untargeted. Everything else it reports (bootloader, mounts, SELinux, root manager) is the device.

Counted again on 2026-12-23 on Android 16 with Zygisk Next 1.5.0, from `/proc/<pid>/maps`: an untargeted
process has no such region, a targeted one exactly these two (476 KiB and 1.26 MiB). The test app's
`exec_bytes` line prints the count.

Options, none taken yet:
- **Look like ART's JIT cache.** Duck exempts executable regions named like ART's code cache
  (`[anon:dalvik-jit-code-cache]`, `/memfd:jit-cache`); naming ours that way (`prctl(PR_SET_VMA,
  PR_SET_VMA_ANON_NAME)`) would pass that check today. It is mimicry: Duck already counts JIT
  cache inodes and Android 10's anonymous zygote cache, so this is the kind of race the module
  avoids.
- **Fewer regions.** The host's region exists because our library stays loaded; whether Zygisk Next
  still needs its own text after specialization decides whether it can go.
- **No resident code.** Every hook points into our code, so this means no hooks; not an option.
- **Hide them from the kernel side (SUSFS).** Some root kernels carry [SUSFS](https://gitlab.com/simonpunk/susfs4ksu),
  whose `add_sus_map` leaves the mappings of a chosen file out of `/proc/<pid>/maps`. That needs our code in
  a file again. Tried on the Android 16 phone with an ordinary library: the command was accepted and the app
  still saw the mapping. The kernel applies it only to processes it marks as unmounted, and this one
  marks isolated processes only. When it does not apply, the app would read our file's path, which is much
  worse than a region with no name. So it could only be used with a check inside the app and a way back.
  It is environment hiding with the kernel's help, so it belongs in rootcheck-haters.

## 1. Plaintext tap: read and replace the data before it is encrypted

**The idea.** Today the module makes the app accept a proxy in the middle of its TLS connection.
The alternative is to leave the TLS connection alone, app to real server, and take the data at the
point where the app hands it to its TLS library, still readable.

**What it would beat, all at once.** Pinning of every kind (nothing about certificates changes),
client certificates including keys locked in secure hardware (the app itself does the TLS), and
servers that recognise a proxy by its TLS fingerprint (the server only ever sees the app).

**How the proxy would see traffic.**

1. The app writes a request into its TLS library. The hook takes the plaintext there.
2. The module sends it to the proxy as ordinary HTTP. The tester reads or edits it.
3. The proxy forwards it to a small relay on the phone, which returns it to the module.
4. The module writes it into the app's real encrypted connection. Responses travel the same way back.

**There is no single hook point.** Each TLS library has its own read and write functions, so this
is per stack, like unpinning. The kernel sees every connection, but only after encryption.
- Android's built-in TLS: `SSL_read` and `SSL_write` are imports of `libjavacrypto.so` (seen on API
  30, next to `BIO_read`, `BIO_write` and `SSL_set_bio`). Same quiet slot rewrite as today.
- An OpenSSL or BoringSSL shipped as shared libraries: the same imports, in the calling library.
- Flutter and other static BoringSSL: no import and, unlike verification, no table member known to
  carry the data path. Needs research before it can be promised.

**Cost.** The largest item on this list, weeks rather than days: HTTP/2 (the plaintext is frames,
so either speak HTTP/2 to the proxy or keep the app on HTTP/1.1 by trimming what it offers), the
timing of blocking and non-blocking sockets, one relay connection per app connection, and new
traces in the app (sockets or pipes to the relay). It would be a per-app mode for the cases the
normal way cannot reach, not a replacement.

**Before starting.** To be picked up together with the review of Re:Encrypt (section 2). Evidence from the app
survey that such apps matter in practice (hardware-key
mutual TLS, fingerprinting servers). A read-only first step is cheap: BoringSSL can be asked for
session keys (`SSL_CTX_set_keylog_callback` is an import of `libjavacrypto.so`), which decrypts a
packet capture without any proxy.

## 2. Crypto tap: keys and plaintext of an app's own payload encryption

**The problem it addresses.** Some apps encrypt request and response bodies themselves, inside TLS.
With TLS open the proxy still shows ciphertext. Re:Encrypt (the Burp extension) solves the proxy
side: given where the ciphertext is and how to decrypt it, it shows plaintext and re-encrypts edits.
What it cannot do by itself is learn the key. Today that means reading the app's code, or sitting in
the middle of its key exchange, and it breaks when the app renews keys mid-session.

**The idea.** The same "before encryption" point exists for payload encryption. A Java or Kotlin app
encrypts through `javax.crypto`, which on Android ends in a few functions `libjavacrypto.so`
imports: `EVP_CipherInit_ex`, `EVP_CipherUpdate` and `EVP_CipherFinal_ex` for AES in CBC or CTR,
`EVP_AEAD_CTX_init` for GCM and ChaCha20, `HMAC_Init_ex`, `ECDH_compute_key` (all seen on API 30).
A wrap on those sees every key, IV and algorithm the app uses, the moment it uses them.

**How it would work with Re:Encrypt, not instead of it.** The tap writes each key it sees (algorithm,
key, IV or nonce, a timestamp) to a root-only file. A small bridge turns that into the JSON
Re:Encrypt already auto-loads every few seconds. Editing stays in Burp, where it works today; the tap
only removes the hunt for the key, including keys that change during a session and keys negotiated
with a key exchange.

**What it would not reach.** Encryption done in pure JavaScript or pure Dart (no native call to
see), and native code with its crypto built in. Apps that call OpenSSL through shared libraries are
reachable the same way as above.

**Cost and place.** Small next to entry 1: a handful of wrapped imports and a log record. It writes
key material to disk, like the client-certificate export. It is not pinning, so by the "one module,
one job" rule it belongs in a sibling module that reuses this one's hook machinery, or here behind a
per-app switch if the owner prefers one module. That is the decision to make first.

## 3. Rules a tester supplies for one app

A file on the phone naming, for one package, a class, method and signature to neutralise (the DEX
path), or a library and byte pattern (native, louder tier). The patch machinery exists; this only
feeds it from a file. It is the generic answer to checks that live in one vendor's own code, which
the tables deliberately do not carry. See "Why the recipe system might never be built" in
`AGENTS.md`: the local file is far smaller than the signed feed discussed there.

## 4. Chromium that is not in the app's own DEX

Done: `android.net.http.HttpEngine` (surface `http_engine`), verified on Android 13 and 16. Done, pending a
device check: the Cronet that Google Play Services delivers (surfaces `chromium` for trust and `cronet` for
pins).

## 5. HTTP/3, IPv6 and the builds left out

- **HTTP/3.** `redirect` blocks UDP port 443 for the app, and every client seen so far falls back to HTTP/2
  over TCP. Reading HTTP/3 itself needs a proxy that speaks it on a redirected UDP port. Worth doing when an
  app turns up that has no fallback.
- **IPv6.** Blocked for the app, which then uses IPv4. Redirecting it needs IPv6 NAT, which many phone
  kernels are built without. Worth doing for an app that only has IPv6 servers.
- **TLS builds the tables do not reach.** mbedTLS 4 linked in with its functions hidden, a wolfSSL hidden on
  purpose, Go before 1.18 or renamed by garble, rustls 0.24 (not released yet). Each waits for an app that
  ships it.
- **32-bit ARM** is not planned.

## 6. Gaps from the external review (2026-12-19)

Three other models were asked what the design misses. What survived checking against the code and
the device, beyond what is already covered or listed above:

- **TLS written in Java**: BouncyCastle and Ktor's CIO engine are done (`bundled_tls`). Not taken: a
  BouncyCastle whose names were minified, because the check sits in a method with no string to find it
  by, and apps usually keep the names (the provider loads its classes by name); OpenJSSE, a library for
  desktop Java 8. Neither was in the apps examined, where `org.openjsse` is only a name OkHttp looks for.
- **Encrypted Client Hello**: dropped for Android's own TLS (Android 17). Chromium's stacks retry
  without it, by their source. Left: a TLS stack the app ships that insists on it; none seen yet.
- Not taken, by the one-vendor rule or because they are not certificate checks: one company's own
  TLS verifier or network stack, messaging protocols with pinned server keys instead of
  certificates (MMTLS, MTProto, Noise; entry 1 is the generic answer for those), channel binding and
  hardware-bound client keys.
