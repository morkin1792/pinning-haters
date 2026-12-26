# Changelog

All notable changes to pinning-haters are recorded here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/); versions follow the module's `module.prop`.

## [Unreleased]

## [0.4.0] - 2026-12-26

"The additions" and "the fixes" under "Verified" ran on phones as a build with the same code as this release that
still called itself 0.3.0.

### Added

- **Go.** An app whose TLS is Go's `crypto/tls` (gomobile, and any other library built with Go 1.18 or
  later) accepts the proxy, and a pin written in Go passes: Go is shown the certificates of the real server
  (`real_chain`), so its own checks run and agree. `go_tls` was a marker until now.
- **Rust.** The same for rustls 0.20 to 0.23 with any verifier, one the app wrote included. Until now only
  the list of public roots compiled into the library was reached.
- **mbedTLS linked into the app's own library**, 2.7 to 3.6. The shared library was already covered. A
  linked-in wolfSSL needs nothing new: it keeps its functions exported, and the existing rows match them.
- Test app: `go_pins`, `rust_pins` and `static_mbedtls`; `exec_bytes` also counts the executable regions that
  have no file behind them.

### Changed

- `real_chain` with `redirect`: the certificates of a server are fetched while the proxy connects to it, and
  those of several servers at the same time. Until now the app waited for one after the other.
- The proxy's CA is added to the system CA folder of a gomobile app by itself only when `real_chain` is off.
  Otherwise the app no longer needs it, and its mount list stays clean. `trust_proxy_ca` still forces it.
- The help texts of the settings page follow.

### Verified

- 0.3.0 on Android 13 with KernelSU and a ReZygisk fork: the whole device matrix, the client-certificate
  export and the WebUI in the KernelSU manager. This is also the first run of the `http_engine` surface on
  a phone. Results in `docs/device-matrix.md`.
- 0.3.0 on Android 16 with KernelSU-Next and Zygisk Next 1.5.0: the whole device matrix.
- The additions above on that Android 16 phone, with the whole matrix again, the relay, the WebUI in the
  KernelSU-Next manager and `trust_proxy_ca` on a phone that keeps its CA folder in an APEX.
- The additions and the fixes below on Android 11 with APatch and Android 16 with KernelSU-Next: the whole
  device matrix.

### Fixed

- `real_chain`: one slow answer from a server no longer counts for the whole life of the app. The app kept
  "no chain" until it was restarted, and the companion kept it for two minutes; a pin the app wrote itself
  failed all that time. The fetch is now tried again after ten seconds.
- `real_chain`: three servers that cannot be found (a blocked advertising host, for instance) no longer stop
  the fetches for all others. Only servers that keep the app waiting count.
- `real_chain`: a server that ends the handshake because it wants a client certificate still gives its own
  certificates, and a server that hangs up in the middle of one cannot end the companion.
- Test app: `webview` and `webview_certificate` could end with "no verdict after 25s" because the garbage
  collector took the WebView during the load, and `webview_certificate` could report the certificate of an
  earlier run because the page came from the WebView's cache.
- `tools/device_matrix.py`: `unity_ca_mounted` no longer counts a certificate mount that another module made
  for the whole phone, and a cell that differs from the expectation is listed with the reason the test app gave.
- `tools/verify_install.sh`: every command runs as root; what followed a `;` did not.
- `tools/device_test.sh demo`: finds the buttons on phones that draw their text in capitals.

## [0.3.0] - 2026-12-23

"Verified on Android 11" below means the Redmi K20 (APatch + Zygisk Next). What has only run on the host
is listed under "Pending checks" in `docs/device-matrix.md`.

### Added

- Cronet in minified apps and the Cronet that Google Play Services brings: public-key pins are dropped
  in the native library (`cronet` is no longer only a marker), where a shrinker cannot hide them, and
  `chromium` also patches the verifier where the shrinker folded two methods into one. Tested on the
  host with the published files of Cronet 114 to 160. The native pin method is verified on Android 11 with
  a bundled Cronet 119 and the Java patches off; the one from Play Services is not yet seen on a device.
- `xamarin_mono` is no longer only a marker: Xamarin.Android apps from before .NET 6 that do TLS with
  Mono's own BoringSSL accept the proxy, also when they pin in C#. Tested on the host with stand-in
  libraries; not yet seen on a device.
- `rust_tls` is no longer only a marker: Rust apps that trust the public root list compiled into their
  library (`webpki-roots`, `webpki-root-certs`) accept the proxy, because its CA takes the place of one
  little-used entry; apps that use `rustls-platform-verifier` have its Java check patched. Tested on the
  host with TLS handshakes and on published Android libraries. The root list is verified on Android 11
  (test app check `rust_roots`; it needs `real_chain`, on by default); the platform verifier is not yet
  seen on a device.
- `bundled_tls` covers mbedTLS and wolfSSL when the app ships them as libraries of their own. Tested
  with TLS 1.2 and 1.3 handshakes on the host (mbedTLS 2.28 to 4.3, wolfSSL 4.8 to 5.9); not yet seen
  on a device.
- `real_chain` covers OpenSSL linked into the app's own library, so a pin check in the same library
  (libcurl's, or the app's own) sees the real server's certificates. Tested with TLS handshakes on the
  host (1.1.1 to 4.1) and verified on Android 11 with 3.5.10 and 4.1.1. New test app check:
  `static_openssl_pins`.
- `real_chain` covers a WebView: `WebView.getCertificate()` and the certificate in `onReceivedSslError`
  are the real server's. Verified on Android 11. New test app check: `webview_certificate`.
- `real_chain` covers a Conscrypt the app bundles or Play services installs. Tested with TLS handshakes
  on a desktop Java VM (2.5.2 and 2.10.0) and on the Android libraries of 2.5.2 to 2.10.0. The bundled
  one is verified on Android 11 (new test app checks `bundled_conscrypt` and `bundled_conscrypt_pins`);
  the one from Play services is not yet seen on a device.
- `static_openssl` covers OpenSSL 4.x. Tested on the host with builds of 4.0.4 and 4.1.1, and verified on
  Android 11 with 4.1.1.
- Unity's `UnityWebRequest` accepts the proxy without the CA mount: its trust check goes through a
  function table inside `libunity.so`, which is found by its shape at the first connection. The layout
  was read in Unity 2021.3 to 6000.7. Verified on Android 11 with Unity 6000.7 and the proxy's CA absent
  from the phone's system store; in a 2021.3 game the table is found and changed as well.
- `http_engine` surface: apps that use Android's own Cronet (`android.net.http.HttpEngine`, Android 14
  and later) accept the proxy, with their public-key pins ignored. The proxy's CA is taken from the
  proxy or from the user certificates and added to the trust store Cronet keeps for tests. Tested on
  the host with the system libraries of Android 14 to 17; not yet seen on a device.
- Encrypted client hello (Android 17): Android's TLS no longer encrypts the server name in a targeted
  app, so the proxy can read it. Not yet seen on a device.
- `bundled_tls` covers TLS written in Java and Kotlin: BouncyCastle's client (both package names) and
  Ktor's CIO engine, minified or not. Tested on the host with the published libraries.
- `bundled_tls` drops libcurl's pinned public key when libcurl is a library of its own. Not yet seen
  on a device.
- The proxy redirect goes through a relay in the root companion: the firewall sends the app's
  connections to it, and it asks the proxy for each real destination with `CONNECT`, so any HTTP
  proxy works as it is (no "invisible proxying"). `companion.log` says where each connection was
  going, how much data went each way and who closed it. On by default with `redirect`;
  `packages.<pkg>.relay: false` sends the traffic straight to the proxy as before. WebUI switch per
  app. Verified on Android 11 with the whole matrix and three real apps.
- The Java patches find their classes by simple name in any package, so a copy of OkHttp, Conscrypt
  or Cronet that a library moved into its own package is patched like the original.
  `relax_hostname_verification` now covers every `HostnameVerifier.verify` in the app, whatever the
  class is called. Verified on Android 11 with an app that ships a moved Cronet and OkHttp, and
  offline over the DEX files of 83 apps.
- `real_chain` for connections to a bare IP address: the companion fetches the certificate the real
  server gives for that address, and the app sees that one. Verified on Android 11 with an app whose
  own checks closed every such connection before.
- `pin_reporting` surface: TrustKit-Android's pin-failure reporter (`BackgroundReporter.pinValidationFailed`)
  returns at once. The platform wrap overrides TrustKit's rejection but keeps its `TrustManager`
  running, so TrustKit used to POST the proxy's chain to its report URIs (TrustKit's default report endpoint by
  default) and broadcast it in-process on every intercepted connection. Verified on Android 11.
- `packages.<pkg>.export_client_cert` and surface `client_cert` (mutual TLS): the client certificate
  and key an app presents are saved for the proxy, when the key is ordinary app data; a keystore key
  is reported as not exportable. With logging on, the log says when a client certificate is in play.
  Test app checks `client_cert` and `client_cert_keystore` against a local `openssl s_server`
  (`tests/test-app/mtls/serve.sh`). Verified on Android 11.
- WebUI: a hint, with a one-tap fix, when a targeted app can open web logins in a browser that is
  not targeted; a switch for the client-certificate export.
- Unity IL2CPP games, TLS written in C# (BouncyCastle, which some HTTP plugins ship): the app's
  verdict, `TlsAuthentication.NotifyServerCertificate`, still runs but can no longer refuse. Its
  implementations are found by walking the classes through libil2cpp's exported reflection API,
  whatever namespace the library was moved to. Verified on Android 11 with Unity 6000.7
  (`csharp_tls_bouncycastle`: fails untargeted, passes targeted and through the proxy); the search
  took 19 ms for 12,761 classes.
- Unity IL2CPP games, .NET's own TLS: `HttpClient`, `HttpWebRequest` and `SslStream` connections
  (system trust, `ServicePointManager` and `ServerCertificateCustomValidationCallback` pins) accept
  the proxy. One entry of the UnityTls function table libunity hands the runtime,
  `unitytls_tlsctx_set_x509verify_callback`, is wrapped so every connection registers a verify
  callback that answers success. The table is found by decoding the store in
  `il2cpp_unity_install_unitytls_interface` (also in libraries built with branch protection) and checked entry by entry before the swap. Verified
  on Android 11 with Unity 6000.7: the pinned checks fail with the surface off and pass with it on.
  Fixture: `dotnet_system_trust`, `dotnet_callback`, `dotnet_sslstream`, `dotnet_servicepoint`.
- Unity IL2CPP games: C# pinning through a `CertificateHandler` is turned off (`unity_il2cpp`, surface
  `foreign_runtime`, now on by default and in the WebUI as "Game engines"). Every handler's verdict
  goes through one method of the base class, `ValidateCertificateNative`; its code pointer in the
  runtime's metadata is swapped once the runtime is up, found through libil2cpp's exported
  reflection API with no names of any game. Data only, no attaching to the runtime. New Unity
  fixture (`tests/unity-app`) and two matrix rows; verified on Android 11 with Unity 6000.7 (the
  pinned request fails with the surface off and passes with it on); a Unity 2021.3 game is patched
  and keeps running.
- `packages.<pkg>.trust_proxy_ca` (automatic): for stacks that read the system CA files themselves
  (Go, some Rust), the proxy's CA joins the system CA folders as that app sees them, through a `tmpfs` in
  its own mount namespace, before any app code runs. The CA is read from the proxy itself, so there
  is nothing to install. On by default only when the app ships `libgojni.so`, because the mount shows in
  the app's own list of mounts. Unity games do not need it; if one still refuses the proxy, the log says
  to set it. Verified on Android 11 with the proxy CA removed from the system folder. WebUI setting per app.
- `hide.self_remap` also re-maps the Zygisk host's own library (the library under `/data/adb/` that
  calls into the module; other modules' libraries are left alone) into anonymous memory. On Zygisk Next, `libzygisk.so` stayed mapped by path in every
  targeted process, and that alone was enough for an anti-cheat to end the app about 25 s after
  launch, with every hook off. Verified on Android 11 (APatch + Zygisk Next 1.4.5): that app, and a
  banking app with commercial RASP that used to close itself, now stay open through the proxy.
- WebUI: a targeted app that the root manager excludes from modules (APatch Exclude, Magisk
  DenyList) is marked `excluded`, with the reason nothing reaches it.
- `tools/app_survey.sh`: launches a list of installed apps under the module and prints what it found
  in each.
- `tools/device_matrix.py`: runs the fixture apps through every configuration on a phone and
  compares each verdict with the expectation. `docs/device-matrix.md` has the procedure and the
  results per device; `docs/tradeoffs.md` says in plain language what each option gives and costs.
  Both tools say so when the proxy answers with its own error page instead of the real site.
- `okhttp_pinner` in minified apps: when `okhttp3.CertificatePinner` has lost its name, the check
  is found by the failure message it builds and patched the same way (`AnchorTarget`). Verified
  on Android 11 with an R8-minified build of the test app (`MINIFY=1 tests/test-app/build_manual.sh`).
- `packages.<pkg>.redirect_ports`: extra TCP ports for the per-package redirect. Verified on
  Android 11.
- WebUI: per-app "Real chain" switch and "Extra redirect ports" field.
- `okhttp_pinner` also covers OkHttp 2.x (`com.squareup.okhttp.CertificatePinner`); its hostname
  verifier joins the opt-in `hostname_verifier` group.
- `cronet_pins` surface: embedded Cronet's `addPublicKeyPins` and
  `enablePublicKeyPinningBypassForLocalTrustAnchors` become `return this` (new `RETURN_THIS`
  replacement), so an app that turned off the local-anchor exemption no longer has its pins
  enforced natively. Verified on Android 11 with the test app's `cronet_pins` check (Cronet 119,
  pins that match nothing, bypass off): `ERR_SSL_PINNED_KEY_NOT_IN_CERT_CHAIN` untargeted, HTTP 200
  targeted.
- `real_chain` for OpenSSL/BoringSSL shipped as shared libraries: the peer-certificate getters are
  hooked in the calling library and return X509 objects parsed from the real chain by the bundled
  library's own `d2i_X509`. Native pin checks in the style of libcurl's pinned public key pass. Test
  app check `dynamic_openssl`; `tools/fetch_testapp_deps.sh` now builds OpenSSL `shared`.
- `real_chain` is **on by default** for targeted apps (owner decision); `packages.<pkg>.real_chain:
  false` opts one app out, `real_chain: false` at the top level turns it off. `real_chain_proxy`
  sends the companion's fetch through an HTTP proxy. Failed fetches are remembered, and a run of
  them pauses fetching, so a phone without its own internet does not stall.
- `real_chain`: the app's conscrypt reports the real
  server's certificate chain, fetched by the root companion over a direct connection, instead of
  the proxy's. Pinning the app does by hand after the handshake (`getPeerCertificates()` digest
  checks) then passes with no app-specific hook. New surface `peer_chain`. Also for statically
  linked BoringSSL (Flutter's dart:io), through the method table's `session_cache_objects` member:
  pinning written in Dart now passes. The test app's `post_handshake_digest` compares against real
  pins (`testPins`) and gains `okhttp_real_pins`; `tests/flutter-app` is a new Flutter fixture with
  the two Dart pinning recipes. Verified on Android 11 (APatch + Zygisk Next) only.

### Fixed

- `tools/device_test.sh maps` printed a shell error instead of the mappings.
- `static_boringssl` took an unrelated pointer for the certificate check in libraries with a BoringSSL
  that predates its method table, and reported them as reached. Such a library is now refused.

## [0.2.0] - 2026-11-12

### Added

- `packages.<pkg>.redirect` (`"<ipv4>:<port>"`, off unless set): the root companion sends that
  package's TCP 80 and 443 to a proxy listener with a firewall rule on its uid, for apps that ignore
  the system proxy (Flutter, most native stacks). UDP 443 and IPv6 80/443 are blocked for the same
  uid so the app falls back from HTTP/3 and IPv6. Nothing is added inside the target process. The rules
  follow the config at each launch and vanish at reboot. WebUI field per package. Verified on
  Android 11 (APatch + Zygisk Next) only.
- WebUI app list with names, versions and icons, searchable by name or package. The data comes from
  `apps.dex`, a helper run as root under `app_process`, so it does not depend on the manager's
  WebView API. `tools/package.sh` now needs `javac`, an `android.jar` and d8.

### Changed

- WebUI redesigned: the targeted apps are the page; each opens to its tier and proxy redirect.
  Settings and logs are collapsed, and the tier, redirect and coverage explanations sit behind
  info buttons. The page states that changes need a force-stop of the app, not a reboot, and that
  a redirect target must accept TLS directly (Burp: "Support invisible proxying").
- WebUI: a button in the header switches between dark and light and the choice is remembered. The
  page still starts from the system setting; a manager's own theme switch does not reach it.

## [0.1.0] - 2026-11-04

First code-complete cut of Phase 1 (the `max` tier) plus the Phase 1.5 and Phase 2 work recorded
below. Verified on two devices (Android 11, APatch + Zygisk Next; Android 16, KernelSU + Zygisk
Next). The release matrix in `docs/testing.md` asks for three Android versions; this tag ships on
two, and Android 12 to 15 and Magisk as a host are still pending (see the Status section of
`README.md`).

### Added

- WebUI log viewer: a summary above each log names the surfaces reached and those present but not reached (with reason, required tier and library), and counts WARN/ERROR lines. Computed in the WebUI from the coverage lines; the target process does nothing extra.
- CI builds the test app with a statically linked OpenSSL 3.4.1 (`tools/fetch_testapp_deps.sh`) and feeds that library to the host tests as an OpenSSL 3.2+ fixture.
- `tools/stability_run.sh`: the automated half of the 24-hour stability criterion.
- `static_openssl` surface at `max`: a statically linked OpenSSL 1.1.1 / 3.x in an app-private library is reached by swapping the `ssl_connect` member of its client `SSL_METHOD` table (`.data.rel.ro`, found through the library's `TLS_client_method`, `SSL_set_verify`, `SSL_get_verify_callback` and `SSL_set_verify_result` exports) for a wrapper that runs the handshake with `SSL_VERIFY_NONE` and stores `X509_V_OK`; the app's verify callback still runs. A build that hides those exports reports `pattern_not_found`; the BoringSSL backend no longer claims OpenSSL libraries. `got::find_export` (DT_HASH / DT_GNU_HASH) and `got::segments_contain` carry it; the host test covers an OpenVPN3 core and the test app bundles an NDK-built OpenSSL 3.0.16 (`OPENSSL_DIR`) for the on-device check.
- The GOT rewriter also rewrites `GLOB_DAT` slots, consumer lists accept a trailing `*`, and `NativeTarget::optional_edge` keeps a consumer's missing imports out of the ladder.
- `go_tls` and `rust_tls` markers: a Go `crypto/tls` or rustls stack statically linked into an app library is reported by the strings it carries, with the library named, so the ladder explains the failure instead of staying silent (`compat`, Phase 2; nothing is hooked).
- `bundled_tls` DEX rows for a Conscrypt the app bundles or Play services installs (`verifyCertificateChain` → return): the platform wrap in libjavacrypto never sees those handshakes. Measured on API 30 that `ProviderInstaller` loads no second stack when the Conscrypt APEX is present, so the rows are for older devices and bundled builds.
- `deferred_load` re-scans after every load in the process, not only after `System.loadLibrary`: the edge is `libdl.so`'s two import slots for the linker's `__loader_dlopen` / `__loader_android_dlopen_ext`, which every `dlopen` / `android_dlopen_ext` call passes through (Dart FFI's `DynamicLibrary.open`, plugin hosts, SDK loaders, packers). The caller address is forwarded unchanged, so names resolve in the real caller's namespace. Contract C3 and `test_got` check the slots on real `libdl.so` files; `tools/pull_reference_libs.sh` now pulls `libdl.so` from the runtime APEX.
- `tools/device_test.sh` (install through a new inode, unlock, config, ladder log, test-app verdicts, demo buttons by text, TCP 443 redirect, mappings) and `tools/dex_callers.py` (call-site finder for diagnosing an app). The host suite gained `test_self_remap`.
- `dart_pinning` targets at `max`: the Android-side `checkConnexion` of the Flutter `http_certificate_pinning` and `ssl_pinning_plugin` packages returns true. Gated by `surfaces.java_dex`; the `libapp.so` marker stays for pure-Dart comparisons.
- `hide.self_remap` (default on): after hooking, the module re-maps its own four mappings into anonymous memory, so its path is gone from `/proc/self/maps`. A generic detector app on Zygisk Next 1.4.5 now reports only the host's `libzygisk.so` in a targeted app. Hooks, the executable-bytes check and the log pipe are unaffected.
- `static_boringssl` surface at `max`: the Flutter method-table backend now runs on every app-private library (one wildcard `PATTERN` entry); originals are kept per library and picked by return address. Verified on the host against WebRTC, OpenTok and Brella builds, and against an OpenSSL build that must not match.
- `flutter` surface at `max`: the first `PATTERN`-style backend. `libflutter.so`'s hidden BoringSSL is reached by swapping the `session_verify_cert_chain` pointer in its `ssl_crypto_x509_method` table (`.data.rel.ro`); the function is located from the `"ssl_client"`/`"ssl_server"` purpose strings it references. Wraps the original, so Dart's `badCertificateCallback` still runs. No executable bytes change. `NativeTarget::locator` and `got::hook_slot` carry it; `tests/host/test_flutter` runs the locator over real engine builds. Flutter now lives under `surfaces.bundled_tls`; the `libflutter.so` runtime marker is gone (the entry reports instead).
- `chromium` surface: WebView / Cronet / HTTP/3 certificate verification bypassed at `max` by the new `CHROMIUM_TRUST_LEAF` kind (the chain's leaf is registered in Chromium's own test trust store before its real verifier runs). `RETURN_NEW_INSTANCE` is available as a generic kind.
- `certificate_transparency` surface: appmattus / babylon CT is disabled per host (`enabledForCertificateTransparency` → false) and its OkHttp interceptor passes through, via the new `INTERCEPTOR_PROCEED` replacement kind, at `max`.

- Zygisk module (API v4; Magisk 26+, KernelSU + ZygiskNext, KernelSU-Next + NeoZygisk, APatch)
  with a root companion that owns config parsing, per-package tier resolution, log files and oat
  eviction. The app process performs no file or property reads of ours.
- Own GOT/PLT rewriter over `.rela.plt` (`got/got_hook.cpp`), the primary hooking primitive. No
  executable bytes are modified at the default tier.
- Platform TLS bypass: wrap of conscrypt's certificate-verify callback through the
  `SSL_set_custom_verify` import of `libjavacrypto.so`. The app's `TrustManager` still runs; only a
  rejection is overridden.
- DEX patching at verification time through the `adler32` import of `libdexfile.so`, with nop-fill
  of the remaining instruction units and no change to `insns_size`, tries or handlers. DEX versions
  035 to 041 (including the Android 15 container format).
- Java targets: OkHttp `CertificatePinner.check` (four overloads, OkHttp 3.x to 5.x). Opt-in
  hostname-verification group (`relax_hostname_verification`): OkHttp `OkHostnameVerifier` and an
  app-bundled Apache `AbstractVerifier`.
- App-bundled BoringSSL/OpenSSL targets hooked in the calling library: `SSL_CTX_set_verify`,
  `SSL_set_verify`, `SSL_CTX_set_custom_verify`, `SSL_set_custom_verify`,
  `SSL_CTX_set_cert_verify_callback`, `SSL_get_verify_result`, `X509_verify_cert`.
- Deferred-load support: native targets are re-evaluated after each library load (see the
  `deferred_load` entry above for the edge).
- Companion-side oat eviction (`/data/app/*/<pkg>-*/oat/*/*` plus oat artifacts under the app data
  directory) and an in-process fallback that hides oat artifacts from ART's `stat`/`open`/`access`
  imports.
- Stealth tiers (`max`, `balanced`, `compat`) as a filter over the target tables, with a global
  ceiling and per-package override. Only `max` has a backend in this release.
- Coverage ladder: one `[coverage]` log line per surface with `present`, `reachable`, `reason`,
  `required_tier` and `current_tier`. Presence markers for Flutter, Dart AOT, IL2CPP, Mono and
  Cronet.
- Logging over the companion socket to `/data/adb/pinning_haters/log/`, root-only, off by default,
  with 7-day / 100 MB rotation.
- Host-side tests: DEX parser and patcher on a d8-built fixture (re-dexed with d8 as a structural
  check), GOT rewriter against the test binary's own imports, config parser and decision logic.
- `tools/pull_reference_libs.sh` (reference libraries from AVD system images) and
  `tools/check_elf_contracts.sh` (the Phase 0.5 ELF contract assertions).
- Module packaging (`module.prop`, `customize.sh`, `service.sh`, `tools/package.sh`) and a WebUI for
  KernelSU and APatch managers.
- Documentation set under `docs/`.

### Changed

- `README.md` now covers install, targeting a package and reading the result; the mechanism summary, host table, configuration reference, log format and build commands moved to `docs/reference.md`.

### Removed

- App- and build-specific rows (one app's network-library probes, Topaz Heartbeat letter wrappers from one build, one Kony build's exit dispatcher) and the `NOP_CALLS` kind they alone used: the module ships generic surfaces only.
- The `rasp` surface (`surfaces.rasp`): the Java root-detection rows (RootBeer, jail-monkey, safe_device, freeRASP, Kony, Datablink), the root-indicator filter (`rasp/path_filter`), the `RETURN_NULL` kind and wildcard-class rows they alone used, `tools/device_trace.sh` and `tools/hprof_refs.py`. Root and tamper hiding moved to [rootcheck-haters](https://github.com/morkin1792/rootcheck-haters); pinning-haters is TLS-only.

### Fixed (review of 2026-11-01)

- GOT hooks published their original pointer only after the slot went live; a thread calling through the slot in that window jumped through null. Originals are now stored first, unresolved (null) weak imports are left alone, and the static BoringSSL / OpenSSL backends publish their per-library entry before the swap.
- OpenSSL 3.2 and later reorder `SSL_METHOD` (`ssl_connect` moved from +48 to +72): the swap took the wrong member there and reported success. The layout now follows the version text; `TLS_method`'s table is swapped too. Verified with NDK-built 3.0.16 and 3.4.1.
- `hide.self_remap` matched mappings by name only; on Magisk, whose module memfd shares ART's `jit-cache` name, it could have replaced the JIT cache's two views with private copies. It now matches device and inode as well, and runs before the hooks go live.
- The companion's secondary-DEX eviction walk ran as root over an app-writable directory, so a swapped-in symlink could steer the unlink outside it. The walk now runs with the directory owner's filesystem identity.
- A log file could grow without bound from the app side, and records could forge log lines; each file is capped at 16 MB and record newlines are flattened. `companion.log` is truncated past 1 MB. Socket writes no longer raise SIGPIPE, and the app's log pipe is non-blocking (a stalled companion drops records instead of parking app threads).
- The DEX interception changed page protection on every checksummed DEX and restored plain `PROT_READ`; it now touches only DEX that hold a target, requires one private mapping (never a shared one, never beyond it) and restores the original protection. A fresh copy of a patched DEX mapped at the same address is patched instead of being answered from the table.
- Try-range relocation could fail after a template was already written, leaving a method ART rejects; it now runs, and fails, before anything is written.
- The oat fallback no longer hides a system or product partition's odex/vdex when its APK or jar has no `classes.dex` (dex-stripped ROMs), which would have left the code unloadable.
- The deferred-load rescan could deadlock against the linker's lock when a library constructor reached a hooked `dlopen`; the wait is now bounded and the rescan handed to the lock holder.
- Smaller: `open(…, O_DIRECTORY)` no longer reads a mode argument that was never passed; the WebUI no longer breaks on a config without a `hide` section (every config from before that option).

### Fixed (2026-11-03)

- A React Native app carrying a protection SDK died with a null-pointer `SIGSEGV` about two seconds into every targeted launch, with every surface switched off and oat eviction disabled. The trigger was the deferred-load edge rewriting `dlopen` import slots inside the app's own libraries, the SDK's included, and the SDK verifies its `.got.plt`. The edge moved to `libdl.so`'s linker slots (above); the module writes no app-private GOT slot for it any more, and that app runs with every surface applied.

- Review of the libdl edge (same day): the evaluated-library set is dropped when the linker's unload counter moves (at most once every 5 s), so a library mapped into an address range a `dlclose` freed is evaluated instead of being mistaken for the one that used to live there; `RTLD_NOLOAD` probes and `dlopen(NULL)` no longer trigger a re-scan; the bounded wait in the dlopen hooks uses `CLOCK_MONOTONIC` (a wall-clock step could stretch the 200 ms bound); the two libdl rows are marked load-bearing, so a missing `__loader_android_dlopen_ext` slot is a `contract_missing` line even when the `__loader_dlopen` slot was rewritten; `skip_consumers` now applies to GOT rows as well as pattern rows; the Go/Rust string markers skip Chromium's libraries like the table rows do.

### Known gaps in this release

- Release matrix: passes on Android 11 (APatch + Zygisk Next) and Android 16 (KernelSU + Zygisk
  Next 1.5.0) only; Android 12 to 15 and Magisk as a host are untested.
- Real apps with enforced pins verified end to end: the HTTP Toolkit demo and a Flutter bank app on
  Android 11, a React Native app carrying a protection SDK on Android 16. The plan asks for three
  F-Droid apps.
- `INLINE_IN_PROVIDER` has no backend (shadowhook is not vendored); no table row needs it today.
  `balanced` and `compat` change only what the coverage log says.
- Stability evidence is automated launch churn (`tools/stability_ondevice.sh`: clean stretches of
  10.5 h, 4 h and 2 h on earlier builds, a 20-minute 60-second-interval run on the release
  candidate), not 24 hours of hands-on use.
- WebUI verified in the APatch manager only; KernelSU's manager and the Magisk JSON path are not
  recorded.
