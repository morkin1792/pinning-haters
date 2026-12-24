# Known limitations

What pinning-haters does not reach, and what it costs. Entries marked *permanent* are design
boundaries; the rest are tier or phase boundaries with a planned path.


## Things that look like a pinning failure and are not the module's to fix

Plain-language costs and trade-offs of every option are in [tradeoffs.md](tradeoffs.md).

- **Traffic another app sends for the target.** The redirect and every override are per app. A
  login opened in a Custom Tab is the browser's traffic; a download handed to the system is the
  system's. Target the browser as well (the WebUI points this out when the app can open web pages).
- **An app the root manager hides root from.** APatch's Exclude list and Magisk's DenyList can also
  keep every Zygisk module out of the app: targeting it then does nothing and leaves no log. Seen on
  APatch with Zygisk Next. The WebUI marks such an app `excluded`; take it off that list (and hide
  root some other way) to intercept it. ReZygisk's source still runs modules in listed apps (pending
  check). KernelSU's per-app "unmount modules" is not marked: it is on for every app by default, so
  it says nothing about one app. With ReZygisk it does not keep modules out, by source; with Zygisk
  Next on KernelSU this is a pending check.
- **Mutual TLS.** A server that demands a client certificate refuses the proxy with pinning fully
  off. `export_client_cert` saves a software key for the proxy; a key in the Android Keystore
  cannot be exported by anything, and that app cannot be intercepted by a proxy.
- **The server recognises the proxy.** A WAF that fingerprints the TLS handshake answers the app
  and blocks the proxy. Nothing on the phone changes that; it is a proxy setting.
- **Protocols that are not HTTP.** MQTT or XMPP over TLS on a redirected port reaches the proxy with
  its real destination, but a proxy that only speaks HTTP cannot carry it. That feature of the app
  stops working while the redirect is on, unless the proxy passes unknown protocols through.
- **Connections to a bare address.** The relay sends them to the right place and `real_chain` shows
  the app the real certificate for that address. With `"relay": false` a proxy usually cannot route
  them, because the connection names no server.

## What `real_chain` changes outside the app

- The chain is fetched from the phone itself, not through the proxy: the server sees one more
  handshake, from the phone's own address. Mind it when the target allow-lists addresses or when
  the server's logs matter. With `redirect` this is every HTTPS server the app connects to, those of
  its WebViews included; without it, only those whose certificates the app looks at.
- A host that serves different certificates to different clients (RSA and ECDSA side by side) may
  hand the fetch a certificate other than the one the app pins. The check then fails as before.
- A host the phone cannot reach directly gets no real chain; the proxy's stays visible and only
  the other overrides apply. The same goes for a name the phone's resolver does not know, which
  happens with apps that resolve names themselves (DNS over HTTPS, a private name service).

## Chromium outside the app's own DEX

- **`android.net.http.HttpEngine`** (Android 14 and later, 13 with an updated system module) is
  Cronet as part of the system. It is covered (`http_engine` in `docs/coverage.md`) and verified on
  Android 13 and 16. It needs the proxy's CA:
  from the proxy set in `redirect`, which must be running when the app starts, or from the phone's
  user certificates. Without one the app keeps refusing the proxy.
- **Cronet delivered by Google Play Services** is covered (`chromium` and `cronet` in
  `docs/coverage.md`). The patches were checked against the files of one version (160); it has not been
  seen working on a device yet.

## Never reachable (permanent)

- **TEE / StrongBox-backed pinning.** A chain validated inside TrustZone or a StrongBox applet,
  with the verdict attested by hardware, cannot be altered by anything running in the rich execution
  environment. No tier will ever reach it.
- **Kernel-level coverage of CRC countermeasures.** A purely Zygisk-resident module cannot intercept
  an anti-tamper library that issues `openat` through a raw `svc` instruction. That is a documented
  boundary for the `balanced` tier's future CRC countermeasures, not a gap that will be quietly
  closed; it would need a separate kernel-module component.

## Out of reach today (tier or phase boundary)

- **Pinning written in Dart** (Dio's `validateCertificate`, a comparison of
  `HttpClientResponse.certificate` or `SecureSocket.peerCertificate`) is AOT-compiled into
  `libapp.so` and no hook reaches the code. It passes with `real_chain` (on by default),
  which makes the certificate Dart reads the real server's (see
  [reference.md](reference.md#showing-the-app-the-real-chain-real_chain)). Without it the
  `dart_pinning` marker still reports the library.
- **Unity pinning the module cannot name.** `CertificateHandler` pinning, .NET's own TLS
  (`HttpClient`, `ServicePointManager` callbacks) and BouncyCastle's TLS, which some HTTP plugins
  ship, are reached (`unity_il2cpp`). BouncyCastle is found by the names `TlsAuthentication` and
  `NotifyServerCertificate`, under any namespace; a game whose build renames them, one that ships
  a different C# TLS library, or one that compares the certificate somewhere else after the handshake is
  not. Mono-backend Unity builds are not a target: Unity 6000.7 refuses
  to build Mono for ARM64 ("select at least one supported CPU architecture"), and Google Play has
  required 64-bit since 2019, so a Unity game on Play is IL2CPP.
- **C# checks after the handshake in old Xamarin.Android.** The validation callback is reached
  (`xamarin_mono`), but it still sees the proxy's certificate: `real_chain` does not cover Mono's own
  TLS. An app that keeps what the callback saw, or compares `SslStream.RemoteCertificate` later, notices.
  TLS written in C# (BouncyCastle) is reached in Unity only. .NET 6 and later use Android's TLS, where
  .NET reads its own verdict again after the handshake; there `real_chain` (on by default) is what
  makes a pin in C# pass.
- **Go and Rust** are covered, pins of the app's own included, by showing their code the real server's
  certificates. What stays out:
  - Everything there needs `real_chain`. With it off, or for a server the companion cannot reach, Go refuses
    the proxy unless `trust_proxy_ca` is on, and Rust unless its roots are a list the module can change. A
    pin then stays.
  - Go before 1.18, and Go builds that rename their functions on purpose (garble). Go's compressed
    certificates, which only the `utls` library asks for.
  - rustls before 0.20 and after 0.23. QUIC in either language, which `redirect` blocks anyway.
  - The server is asked on port 443, because neither stack knows its port at that point. A server on another
    port that has other certificates there is shown wrongly, or not at all.
  - An app that prints the certificates Go gives its callback sees up to three more than the server sent. In
    Rust, the list read after the handshake has the length of the proxy's list, with the real
    certificates in it.
  - The first connection to each server waits for the fetch, up to 8 seconds when the server does not
    answer.
- **Flutter's own TLS** (`dart:io` over the BoringSSL built into `libflutter.so`, hidden visibility,
  no exported `SSL_*`) is reached at `max` through a pointer swap in BoringSSL's
  `ssl_crypto_x509_method` table, located by heuristic. Reported as `flutter`. Two things the module
  cannot change: `dart:io` ignores the Android HTTP proxy setting and user-installed CAs, so Flutter
  traffic only reaches a proxy with the per-package `redirect` key (`docs/reference.md`); and a Flutter
  engine built from a BoringSSL that no longer references the `"ssl_client"`/`"ssl_server"` purpose
  strings makes the locator return nothing (the ladder then says `reason=pattern_not_found`;
  `tests/host/test_boringssl_table` against the engine's `libflutter.so` is the check).
- **Root and tamper detection.** Not this module's job: it changes TLS verification only, and an
  app that refuses to run on a rooted device stays refused. Root and tamper hiding moved to a
  separate module.
- **Flutter pinning packages.** `http_certificate_pinning` and `ssl_pinning_plugin` are patched
  (`dart_pinning`), because their comparison runs in the plugin's Android code. A Dart
  `badCertificateCallback` or a custom `SecurityContext` is already covered by the BoringSSL swap.
  An app that reads `SecureSocket.peerCertificate` in Dart and compares digests itself needs
  `real_chain` (above). R8 may rename plugin
  classes in a minified app, in which case the target reports `present=no`.
- **Statically linked BoringSSL** in an app-private library is reached at `max` through the same
  method-table swap as Flutter (`static_boringssl`), *if* its chain check runs through the classic
  `SSL_CTX_set_verify` path. A static BoringSSL whose user installed a custom-verify callback
  (`SSL_CTX_set_custom_verify`, as Cronet does) never consults the table; Cronet is reached through
  its Java verifier instead, anything else of that shape is not. **Statically linked OpenSSL** has no
  x509 method table, but its client `SSL_METHOD` is one, and `max` swaps that table's `ssl_connect`
  (`static_openssl`) when the build keeps its exports: the handshake runs with verification
  relaxed and the stored verify result reads OK. A build that hides `TLS_client_method` /
  `SSL_set_verify` / `SSL_get_verify_callback` / `SSL_set_verify_result` (hidden visibility, a
  version script) reports `static_openssl present=yes reachable=no reason=pattern_not_found`; that
  needs an inline hook (`balanced`, not shipped). Same for any library whose verify calls do not
  cross a library boundary and that is none of BoringSSL, OpenSSL, mbedTLS, Go and rustls. An app that checks the chain itself
  after the handshake (`SSL_get_peer_certificate` plus a digest compare) sees the real server's certificates with `real_chain`,
  under the same condition: the build keeps its exports. `SSL_get0_verified_chain` still shows the proxy's.
- **Apps on adopted storage** (`/mnt/expand/<uuid>/`) are not evicted by the companion and are
  reported with `reason=system_app`; the DEX path then relies on `aot.stat_hook_fallback` alone.
- **Cronet** verifies chains in Java, which is patched (`chromium`), and its pins are dropped in Java
  and in its native library (`cronet_pins`, `cronet`). A Cronet whose verifier an app's shrinker
  reshaped in a way the patch does not know reports `no_callee`; the two shapes seen so far are known.
- **The `balanced` and `compat` tiers themselves.** Neither has a backend yet.
  Raising the tier changes the coverage lines, not what is installed (`docs/stealth-tiers.md`).
- **libcurl `CURLOPT_PINNEDPUBLICKEY`** is dropped where the app sets it, when libcurl is a shared
  library and its caller another one. With libcurl linked into its caller there is no import to
  rewrite and curl still compares the key itself. It then passes with `real_chain`, which shows curl the
  real server's key; without `real_chain`, or with a linked-in OpenSSL that hides its exports, it fails.
- **mbedTLS and wolfSSL.** Covered as libraries of their own and linked into the app's library. Not
  covered: an mbedTLS 4 linked in with its functions hidden (its key tables have no function that runs at
  the right moment), one built with `MBEDTLS_PK_USE_PSA_EC_DATA` when the server's key is not RSA, and a
  wolfSSL whose functions were hidden on purpose, which its build does not do by itself. A pin the app
  compares by hand after the handshake (`mbedtls_ssl_get_peer_cert`, `wolfSSL_get_peer_certificate`) still
  sees the proxy's certificate; one in a verify callback is replaced and passes.
- **TLS written in Java or Kotlin.** BouncyCastle is found by a method name and a type of the library,
  so a build that minified those names is not found (Ktor is, by its error message). For both, the
  app's own check does not run, unlike with Android's TLS; code that waits for its own check to have
  been called would notice. `real_chain` does not apply. Other Java TLS stacks are not covered.
- **App-specific post-handshake checks.** Code that calls `getPeerCertificates()` or
  `WebView.getCertificate()` and compares digests passes with `real_chain`, which is on by default. Without
  it, or when the companion cannot reach the server, such a check is a per-app Java target, not a default
  list. `docs/adding-hooks.md` describes how to add one.
  The signature in the proxy is a completed handshake followed by a client-side close.
- **Bootclasspath classes** cannot be patched: they are AOT-compiled into the boot image before the
  module exists. Everything that matters on the bootclasspath is reached through the conscrypt wrap
  instead, with one exception below.
- **Native TLS stacks accept a wrong hostname whenever they are targeted.** In Flutter, a static
  BoringSSL and a static OpenSSL the name check runs inside the chain verification the module
  overrides (`X509_verify_cert` with the host set as a verify parameter), so a certificate for
  another name is accepted whether `relax_hostname_verification` is on or off. When the chain is
  also untrusted, the name check is never even reached, so the override cannot tell the two apart
  and keep one. Java stacks are unaffected: their hostname verifiers run after the handshake and
  follow the switch. For an engagement this rarely matters (the proxy's certificate names the right
  host); it does mean the switch is not the whole story for native code.
- **The platform `org.apache.http.legacy`.** The hostname-verifier entries for
  `org.apache.http.conn.ssl.AbstractVerifier` reach only a copy the app bundles itself. The platform
  copy is a dexpreopted system library and is not reached by the DEX path.
- **`relax_hostname_verification` does not reach `HttpsURLConnection`'s default verifier.** That
  verifier is the platform's internal OkHttp copy (`com.android.okhttp`), bootclasspath, so it is
  not patchable; a verifier in the app's own code is, whatever its name. Observed on the HTTP Toolkit
  demo (2026-10-25): with an untrusted proxy certificate for the *wrong* name, its
  `HttpsURLConnection` request stayed red at `max` with the switch on, while the Flutter request,
  whose hostname check sits inside `X509_verify_cert`, passed. Give the proxy a certificate whose
  name matches (Burp's per-host mode, or a custom certificate with the right SANs); hostname
  verification is not pinning and the module is not the tool for it.
- **DEX loaded with verification disabled** (for example `-Xverify:none` runtimes, or any path where
  ART skips `DexFileVerifier`, including a surviving vdex with `VerifierDeps`) is never seen by the
  `adler32` interception and is not patched. Oat eviction and the stat fallback exist to prevent the
  vdex case; `docs/coverage.md` explains how to tell when it happened.
- **Native libraries loaded without `libdl.so`** (a loader that calls the linker by hand or maps
  ELF images itself) are not re-scanned. Everything that goes through `dlopen` /
  `android_dlopen_ext`, from Java or from native code, is.
- **Two different bundled TLS providers** in one process (two BoringSSL copies): the first one
  hooked wins for each symbol; the second is skipped with a warning, because the recorded original
  pointer can only belong to one provider.
- **Capacity ceilings**, chosen for a small footprint: at most 512 loaded libraries are examined,
  at most 256 GOT slots rewritten, and at most 64 patched DEX files remembered for re-checksum
  requests, per process. Apps beyond a ceiling get a warning line and the excess is not installed.
- **System and priv-apps** keep their oat artifacts on a read-only partition (`/system/app/<x>/oat/`)
  or in `/data/dalvik-cache/`. Nothing can be evicted there; the in-process stat fallback hides the
  `/oat/` ones so the DEX path still runs, but `/data/dalvik-cache/` entries are left alone (boot
  image extensions live next to them). The coverage line says `reason=system_app`.
- **x86_64** (emulators) is backlog. **ARM32** is out of scope. **Android 10** is unsupported.

## Costs you will notice

- **Slower app start for targeted packages.** Oat eviction means the app runs under the interpreter
  plus JIT for that launch, and ART may recompile in the background afterwards (which the companion
  evicts again at the next launch). This is the price of the DEX path working at all and is not a bug.
  It affects only packages in `packages`.
- **Absent oat artifacts are themselves observable.** An app that checks for its own `.odex` will
  notice. See `docs/threat-model.md`.
- **One extra file descriptor** in the target process while logging is enabled.
- **`redirect` covers IPv4, TCP ports 80 and 443 and the ports you add.** HTTP/3 and IPv6 are
  blocked for that app rather than intercepted
  ([backlog](backlog.md#5-http3-ipv6-and-the-builds-left-out)), other ports are left alone, and the app loses HTTP and
  HTTPS while the proxy is unreachable. Verified on APatch and KernelSU; Magisk
  as a host is untested for this key.
- **The relay lives in the module's root process.** If that process dies, the redirected app has no
  HTTP or HTTPS until it is opened again. It serves at most 1024 connections per app at a time, one
  thread each.
- **The relay waits for the app to speak first**, as HTTP and TLS clients do. Do not add the port of a
  protocol where the server greets first (SMTP, MySQL) to `redirect_ports`: it would hang.

## Stealth posture

- **The host does not hide itself.** Zygisk Next 1.4.5 keeps `libzygisk.so` mapped by path in every
  process where a module stays loaded. `hide.self_remap` moves both that library and the module's own
  into anonymous memory; with it off, both paths are readable in the app's memory map. Zygisk Next 1.5.0
  can load modules into anonymous memory by itself (`znctl memory-type anonymous`). Either way two unnamed
  executable regions remain, and a strict detector can count them
  ([backlog](backlog.md#0-what-a-detector-still-sees-anonymous-executable-memory)).
- **`max` is quiet, not invisible.** GOT snapshot comparison, in-memory-DEX versus APK-DEX
  comparison and noticing missing oat artifacts all work against it. RASP products (Promon SHIELD,
  Talsec, Appdome, Build38, V-Key, DexProtector) are not engaged in Phase 1. Expect banking,
  payment, government and DRM apps to detect or resist it until Phase 2.
- **Not a replacement for a system CA.** For broad interception of apps you have not targeted,
  install the proxy CA as a system CA with a separate module. For targeted packages, no CA is needed.
