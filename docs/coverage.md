# The coverage ladder

When a bypass does not work, the log tells you which surface the app has, whether the module reached
it, and if not, why and what to change. This document is the reference for those lines. It is the
first thing to read before opening an issue, and the first thing maintainers will ask for.

## Getting the lines

1. Set `"log": { "enabled": true }` in `/data/adb/pinning_haters/config.json` (`docs/reference.md`, "Configuring").
2. Force-stop the app and start it again. Exercise the connection that fails.
3. Read the newest file:

```sh
adb shell su -c 'f=$(ls -t /data/adb/pinning_haters/log/*.log | head -1); grep -E "\[init\]|\[coverage\]" "$f"'
```

Coverage lines are `INFO` level, so they appear without `verbose`. `verbose` adds the `DEBUG`
lines that show individual decisions (each patched method, each hidden oat path, each overridden
verdict), which are useful once you know which surface to look at.

If there is **no log file at all** for the launch, the package was not a target: logging only starts
for targeted packages. Check the package name in `packages`, and check
`/data/adb/pinning_haters/log/companion.log` for config parse errors.

## Line anatomy

```
[2026-10-24 12:00:01.125] [INFO ] [coverage] surface=platform_tls present=yes reachable=yes applied=1 style=got target=SSL_set_custom_verify
[2026-10-24 12:00:02.410] [INFO ] [coverage] surface=okhttp_pinner present=yes reachable=yes applied=3/4 dex_size=8482816
[2026-10-24 12:00:01.130] [INFO ] [coverage] surface=flutter present=yes reachable=yes applied=1 style=pattern target=ssl_crypto_x509_session_verify_cert_chain lib=libflutter.so
[2026-10-24 12:00:01.127] [INFO ] [coverage] surface=aot present=yes reachable=no reason=contract_missing target=openat consumer=libartbase.so|libart.so|libdexfile.so
[2026-10-24 12:00:01.131] [INFO ] [coverage] surface=unity_il2cpp present=no
```

Every line starts with `[coverage] surface=<name>` followed by `present=` and, when present,
`reachable=`. The remaining fields depend on the outcome:

| Field | Values | Meaning |
|---|---|---|
| `surface` | one of the names in the table below | The pinning surface (or supporting mechanism) this line is about. |
| `present` | `yes` / `no` | `yes`: the library, runtime, or class this surface lives in is loaded in this process. `no`: it is not; nothing to do. |
| `reachable` | `yes` / `no` | `yes`: the module installed something for it. `no`: it did not, and `reason` says why. Only present when `present=yes`. |
| `applied=N` | integer | Native: how many import slots were rewritten (one per consumer library that had the edge). |
| `applied=N/M` | integers | Java (per DEX): `N` methods patched. `M` is what the table looked for: one for each matching method, plus one for each row whose class is here without that overload, so `3/4` with one overload absent in this library version is normal. An app with several copies of a library (its own and one inside an SDK), or several host name checkers, counts them all: `9/9`. |
| `dex_size` | bytes | Java: size of the DEX in which the class was found. Identifies which DEX of a multidex app the line refers to. |
| `style` | `got` / `inline` / `pattern` | The hook style that was used (`reachable=yes`) or would be needed (`reason=backend_unavailable`). |
| `target` | symbol name | Native: the imported symbol whose slot was (or would be) rewritten. |
| `lib` | basename | The library that triggered the line. Present on marker lines and on lines emitted after a deferred load. |
| `consumer` | `a.so\|b.so` | With `contract_missing`: the candidate consumer list that was searched. |
| `reason` | see next table | Why `reachable=no`. |
| `required_tier` | `max` / `balanced` / `compat` | The lowest tier at which this surface is reachable. |
| `current_tier` | tier | The effective tier for this package (global ceiling or per-package override). |
| `note` | quoted text | Marker lines: a one-sentence explanation of what the runtime does with TLS. |

## Reasons

| `reason` | Meaning | What to do |
|---|---|---|
| `tier` | The entry's `min_tier` is above the package's effective tier. | Set `packages.<pkg>.stealth` to the `required_tier` shown, for that package only (`docs/stealth-tiers.md`). Today that will turn this into `backend_unavailable`, below. |
| `backend_unavailable` | The tier permits the entry but the hook style (`inline`, `pattern`) has no implementation in this release. | Nothing you can configure. This is Phase 1.5 work; the line exists so the gap is visible. |
| `surface_disabled` | The entry's surface group is switched off in `surfaces`. | Turn the corresponding `surfaces.*` key back on. |
| `aot.stat_hook_fallback=false` | The in-process oat-hiding hooks are disabled by config. | Only matters if eviction did not succeed (`oat_evicted=0` in the `[init]` line). Re-enable `aot.stat_hook_fallback`. |
| `relax_hostname_verification=false` | A hostname verifier class is present but hostname relaxation is off (the default). | Usually nothing: a proxy presenting a certificate for the right host does not need it. Set `relax_hostname_verification: true` only if the app pins a hostname your setup cannot satisfy. |
| `contract_missing` | The named consumer library is loaded but has no import slot for `target`. The ELF contract this edge rests on does not hold on this build. | For `aot` members it is expected (see "Expected noise"). For `platform_tls` with `target=SSL_set_custom_verify`, `java_dex`, or `deferred_load` it is a real gap: open an issue with the `[init]` line and the device model; `docs/android-versions.md` tracks which builds were verified. |
| `no_proxy_ca` | `http_engine` only: no interception CA was known at launch. The proxy set in `redirect` did not answer or sent no root, and the phone has no user CA. | Start the proxy before the app, or install its CA as a user certificate. |
| `system_app` | the package is not installed under `/data/app`; its oat artifacts are on a read-only partition and cannot be evicted. `reachable=yes` means the stat fallback is covering it, `reachable=no` means `aot.stat_hook_fallback` is off | enable `aot.stat_hook_fallback` |

Marker lines carry `required_tier` and `current_tier` without a `reason`: the runtime was detected, and
nothing at the current tier reaches it. Dart always gets one. Go and Rust get one only for a release that
`go_tls` and `rust_tls` do not know, or for a build whose names were changed on purpose.

With `real_chain` off, `go_tls` and the first `rust_tls` row have nothing to show the app. Their lines then
read `reachable=no reason=pattern_not_found`, and the `[go_tls]` or `[rust_tls]` line above them says
`real_chain is needed`.

## Surfaces

| `surface` | What it is | `present=yes` means | Reached by | Required tier | Config |
|---|---|---|---|---|---|
| `platform_tls` | Everything that validates through a `javax.net.ssl` `TrustManager` during the handshake: platform trust, Network Security Config pin-sets, TrustKit, custom `X509TrustManager`s, Volley, gRPC-over-OkHttp | `libjavacrypto.so` is loaded (always, in every app) | GOT wrap of `SSL_set_custom_verify` in `libjavacrypto.so`; the app's `TrustManager` still runs, its rejection is overridden. On Android 17 a second slot, `SSL_set1_ech_config_list`, drops the key for an encrypted server name, which the proxy could not read; earlier versions do not have it, and nothing is reported | `max` | `surfaces.platform_tls` (default on) |
| `java_dex` | The DEX interception itself: the `adler32` edge in `libdexfile.so` that lets every Java target below be patched | `libdexfile.so` is loaded (always) | GOT | `max` | `surfaces.java_dex` (default on) |
| `okhttp_pinner` | `okhttp3.CertificatePinner.check` and `check$okhttp`, OkHttp 3.x to 5.x, and `com.squareup.okhttp.CertificatePinner.check`, OkHttp 2.x, in those packages or moved to an SDK's own. In a minified app, where those names are gone, the method is found by the failure message it builds (`Certificate pinning failure!`) and counted on the same line. Runs *after* the handshake, so the platform wrap cannot help | the class is defined in a DEX that ART verified during this session | DEX patch (`return-void`) | `max` | `surfaces.java_dex`; needs the verifier to run, which needs `aot.evict_oat` or `aot.stat_hook_fallback` |
| `certificate_transparency` | appmattus (formerly babylon) Certificate Transparency: the OkHttp interceptor, the HostnameVerifier wrapper and the TrustManager wrapper. All post-handshake | the library's classes are defined in a DEX that ART verified during this session | DEX patch: `enabledForCertificateTransparency(host)` returns false (CT off for every host, delegate hostname check untouched); the interceptor body additionally becomes `return chain.proceed(chain.request())` | `max` | `surfaces.java_dex`; same verifier requirement; `no_callee` in the log means the DEX never references `okhttp3.Interceptor.Chain` |
| `chromium` | WebView, Cronet and HTTP/3: Chromium verifies chains in its own Java code (`AndroidNetworkLibrary.verifyServerCertificates`), inside the WebView provider's or the app's Cronet DEX, in Chromium's own package or a relocated one, never through conscrypt's callback | that DEX was verified in this process (the provider APK's own oat artifacts are hidden by the stat fallback) | DEX patch: the method first registers the chain's leaf in Chromium's own test trust store (`addTestRootCertificate`), then runs the real inner verifier, which now succeeds and returns a proper non-empty verified chain with `is_issued_by_known_root=false` (no pin enforcement) | `max` | `surfaces.java_dex` and `aot.stat_hook_fallback` (the provider's oat lives in another package, so companion eviction does not cover it); `applied=1/2` is normal, the two rows are the 5- and 3-argument shapes; one test-store entry is added per TLS handshake while targeted |
| `pin_reporting` | Pin-failure reporters: TrustKit-Android's `BackgroundReporter`. The platform wrap overrides TrustKit's rejection but lets its `TrustManager` run, so without this TrustKit would still POST the served chain (the proxy's CA included) to its report URIs, TrustKit's default report endpoint by default, and broadcast it in-process | the class is defined in a DEX that ART verified during this session | DEX patch: `pinValidationFailed` returns at once (`return-void`); `checkServerTrusted` still runs | `max` | `surfaces.java_dex` |
| `cronet_pins` | Cronet's own public-key pins (`addPublicKeyPins`) and the switch that exempts chains from a non-built-in root (`enablePublicKeyPinningBypassForLocalTrustAnchors`). Chromium enforces them natively once the app turns the exemption off | embedded Cronet's `CronetEngineBuilderImpl` is defined in a verified DEX, in any package | DEX patch: both builder methods `return this`, so no pin is registered and the exemption keeps its default. In a minified app these methods may be gone; the `cronet` row does the same job natively | `max` | `surfaces.java_dex` |
| `http_engine` | `android.net.http.HttpEngine`, the Cronet that is part of Android (14 and later, and 13 with an updated system module). Two lines: `target=X509Util` is trust, `target=CronetUrlRequestContext.addPkp` is the app's pins | the system's Cronet library (under `/apex/`) is loaded: when the app first uses `HttpEngine`, or from the start on Android 17 | trust: the interception CA is added to Cronet's own test trust store through JNI at start-up, so Cronet's check still runs and accepts the proxy; pins: pointer swap in the library's table of native methods (`.data.rel.ro`), or the method registered again when the system loaded the library first. Verified on Android 13 and 16 | `max` | `surfaces.bundled_tls` (default on). `reason=no_proxy_ca`: see above |
| `peer_chain` | `real_chain` (on by default for targeted apps): conscrypt's `SSL_get0_peer_certificates` returns the real server's chain, so hand-written post-handshake pin checks and `TrustManager`s see genuine certificates | `libjavacrypto.so` is loaded (always) | GOT rewrite of `SSL_get0_peer_certificates` in `libjavacrypto.so`; for a static BoringSSL (`libflutter.so`), a swap of the method table's `session_cache_objects` member, reported as a second line with `style=pattern lib=<library>`; for a bundled shared libssl, GOT rewrites of the certificate getters in the calling library (`target=SSL_get1_peer_certificate lib=<library>` and friends); for a Conscrypt the app bundles, the entry of its certificate method in the JNI registration table (`target=NativeCrypto.SSL_get0_peer_certificates style=pattern`); for a WebView, a GOT rewrite of `d2i_X509_bio` in `libjavacrypto.so`; chain fetched by the companion. Go and rustls have lines of their own (`go_tls`, `rust_tls`). `reason=real_chain=false` unless `real_chain: false` | `max` | on unless `real_chain: false` globally or for the package; `surfaces.platform_tls` |
| `client_cert` | Mutual TLS: the call where conscrypt gives BoringSSL the client certificate and key. The log line says a client certificate is in play; with `export_client_cert` both are saved for the proxy | `libjavacrypto.so` is loaded (always); the slot is only taken when logging or the export is on | GOT wrap of `SSL_set_chain_and_key` in `libjavacrypto.so`; the original runs unchanged | `max` | `export_client_cert: true` per package, or `log.enabled`; `surfaces.platform_tls` |
| `hostname_verifier` | Every class that implements `HostnameVerifier.verify(String, SSLSession)`, under any name; plus the internal overloads of OkHttp's `OkHostnameVerifier` and of an app-bundled Apache `AbstractVerifier`. Not pinning | such a class is defined in a verified DEX | DEX patch (`return-true` / `return-void`) | `max` | `relax_hostname_verification: true` |
| `bundled_tls` | App-shipped BoringSSL/OpenSSL with exported symbols, used by libcurl, gRPC, Qt or the app's own code; libcurl's own public-key pin; mbedTLS and wolfSSL, as libraries of their own (`libmbedtls.so`, `libwolfssl.so`) or linked into the app's; TLS written in Java or Kotlin (BouncyCastle, Ktor's CIO engine); and a Conscrypt the app bundles (`org.conscrypt`, OkHttp's `ConscryptPlatform`, gRPC) or that Play services installs (`com.google.android.gms.org.conscrypt`), whose statically linked BoringSSL the platform wrap never sees | at least one app-private library importing the verify symbols was hooked; for Conscrypt, BouncyCastle and Ktor, the class is defined in a verified DEX | GOT in the *calling* library: `SSL_CTX_set_verify`, `SSL_set_verify`, `SSL_CTX_set_custom_verify`, `SSL_set_custom_verify`, `SSL_CTX_set_cert_verify_callback`, `SSL_get_verify_result`, `X509_verify_cert`, and `curl_easy_setopt` (only the pinned public key options are dropped) when libcurl is a library of its own; for mbedTLS `mbedtls_ssl_setup` and `mbedtls_ssl_set_verify`, which put in a verify callback that clears every problem found; for wolfSSL `wolfSSL_new`, `wolfSSL_set_verify` (verification off) and `wolfSSL_get_verify_result`; a wolfSSL linked into the app's library is reached by the same imports, because it stays exported. An mbedTLS 2.7 to 3.6 linked in with hidden functions has none: there a pointer is swapped in its tables of key types (`.data.rel.ro`, `target=mbedtls_pk_info_t.ctx_alloc_func style=pattern`), which it uses while it reads the server's certificate, and the connection gets the same verify callback; for BouncyCastle a DEX patch of every `notifyServerCertificate` (`return-void`); for Ktor the call to `checkServerTrusted` is removed from its handshake method, which is found by its error message, so minified copies match too; for Conscrypt a DEX patch of `verifyCertificateChain` (`return-void`; a replacement, the TrustManager is not invoked). On API 30 with the Conscrypt APEX, `ProviderInstaller` loads no second stack, measured; the rows matter for older devices and bundled builds | `max` | `surfaces.bundled_tls` (default on); the Conscrypt, BouncyCastle and Ktor rows also need `surfaces.java_dex` |
| `cronet` | The same pins on the native side, for a Cronet the app ships, minified or not, and for the one Google Play Services brings. Trust is the `chromium` row | a library with `cronet` in its file name is loaded | pointer swap in the library's table of native methods (`.data.rel.ro`), between its load and its `JNI_OnLoad`: the method every pin goes through does nothing. Pending a device check | `max` | `surfaces.bundled_tls` (default on) |
| `flutter` | `dart:io` TLS inside `libflutter.so` (hidden-visibility BoringSSL, no exported `SSL_*`) | `libflutter.so` is loaded | pointer swap in BoringSSL's `ssl_crypto_x509_method` table (`.data.rel.ro`): the `session_verify_cert_chain` member is wrapped so a rejected chain is accepted. Located from the `"ssl_client"`/`"ssl_server"` purpose strings, not from a symbol; no executable bytes change. The same backend serves `static_boringssl`; this line is the `libflutter.so` instance | `max` | `surfaces.bundled_tls` (default on). Flutter ignores the system proxy: send its traffic there with `packages.<pkg>.redirect` |
| `static_boringssl` | Statically linked BoringSSL in any app-private library other than `libflutter.so` (WebRTC, OpenTok, Brella, private curl builds), when its chain check runs through the classic `SSL_CTX_set_verify` path | the library carries the `"ssl_client"`/`"ssl_server"` purpose strings | pointer swap in its `ssl_crypto_x509_method` table, same backend as `flutter`; `reason=pattern_not_found` when the strings exist but no table does (a BoringSSL laid out differently; an OpenSSL is left to `static_openssl`) | `max` | `surfaces.bundled_tls` (default on) |
| `static_openssl` | Statically linked OpenSSL 1.1.1 / 3.x / 4.x in an app-private library (OpenVPN cores, SDKs that bundle libssl, the app's own build) whose chain check is a direct call, so no GOT slot exists | the library carries an `OpenSSL 1.`/`OpenSSL 3.`/`OpenSSL 4.` version text that is not BoringSSL's "compatible" one | pointer swap in the client `SSL_METHOD` tables (`.data.rel.ro`; both `TLS_client_method`'s and the generic `TLS_method`'s, with the member layout of 1.1.x–3.1 or of 3.2 and later taken from the version text): the `ssl_connect` member is wrapped so the handshake runs with `SSL_VERIFY_NONE` (the app's verify callback still runs, its verdict no longer aborts) and `SSL_get_verify_result` reads `X509_V_OK` afterwards. With `real_chain` the session then receives the real server's certificates, for pin checks made in the same library. The table is found through the library's own exports (`TLS_client_method` decoded, `SSL_set_verify`, `SSL_get_verify_callback`, `SSL_set_verify_result`); no executable bytes change. `reason=pattern_not_found` when the build hides those exports (`-fvisibility=hidden`, a version script) | `max` | `surfaces.bundled_tls` (default on). OpenSSL ignores the system proxy like Flutter does: redirect its TCP 443 (`packages.<pkg>.redirect`) or use the untrusted-root host |
| `dart_pinning` | Flutter pinning packages. `http_certificate_pinning` and `ssl_pinning_plugin` do their check in the plugin's *Android* code (`checkConnexion`, fetches the server digest over its own connection and compares), which is a DEX target; a pure-Dart comparison of `SecureSocket.peerCertificate` would live in `libapp.so` and is out of reach | the plugin class is defined in a verified DEX (targets); `libapp.so` is loaded (marker, always printed for Flutter apps) | DEX patch (`return-true`) for the plugins; nothing for pure Dart | `max` for the plugins; `compat` for the marker | `surfaces.java_dex` (default on) |
| `unity_il2cpp` | Unity: `UnityWebRequest`'s own trust check, and pinning written in C# and compiled by IL2CPP: `CertificateHandler`, .NET's TLS, BouncyCastle's TLS | `libunity.so` or `libil2cpp.so` is loaded | the code pointer of `CertificateHandler.ValidateCertificateNative`'s MethodInfo (heap data), found through libil2cpp's exported reflection API once the runtime is up: every handler accepts (`[unity_il2cpp] ... now accepts every certificate`; `applied=1` on the coverage line only means the patch thread started, the `[unity_il2cpp]` lines say what it did). And .NET's own TLS (`HttpClient`, `HttpWebRequest`, `SslStream`, so `ServicePointManager` and `ServerCertificateCustomValidationCallback` pins): the `unitytls_tlsctx_set_x509verify_callback` entry of the UnityTls table libunity hands the runtime, so every connection registers a verify callback answering success (`.NET TLS ... now accepts every certificate`). `UnityWebRequest` is a curl inside libunity with a UnityTls table of its own; it is found at libunity's first `connect` and gets the same change (`UnityTls tables accepting every certificate: 2`). And TLS written in C# (BouncyCastle, under any namespace): every class that implements `TlsAuthentication` has the code pointer of its `NotifyServerCertificate` swapped for a wrapper that runs the original and drops the exception it refuses with (`TLS written in C#: N certificate checks overridden`, then `... refused the certificate; overridden` when one does; `no TLS written in C#` when the game has none) | `max` | v0.2.0 |
| `xamarin_mono` | Xamarin.Android before .NET 6 doing its own TLS with Mono's BoringSSL: a pin in `ServicePointManager.ServerCertificateValidationCallback` or an `SslStream` callback. .NET 6 and later (MAUI) use Android's TLS: `platform_tls` and `real_chain` | `libmono-btls-shared.so` is loaded | GOT in `libmonosgen-2.0.so` and `libmonodroid.so`: `dlsym`, which answers the lookup of the function that registers the C# callback with a wrapper. The callback still runs, its rejection is overridden. Pending a device check | `max` | `surfaces.foreign_runtime` (default on) |
| `go_tls` | Go's `crypto/tls`, linked into an app library (gomobile, or any library built with Go): trust, and pins in `VerifyPeerCertificate`, `VerifyConnection` or made after the handshake | an app-private library carries Go's function table and the names of `crypto/tls`; the line names it | pointer swap in `.data.rel.ro`: the methods that read a handshake message, and the functions that choose a TLS 1.2 key exchange. Go receives the real server's certificates and its own checks run on them; the proxy's certificate is put in place only to check the proxy's signature. `[go_tls] <library>: crypto/tls verifies the real chain`, and with `log.verbose` one line per connection | `max` | `surfaces.bundled_tls` (default on), and `real_chain`. Go 1.18 and later; an older one, or a build that renames its functions, gets a marker line, and `trust_proxy_ca` is what is left for it. Go ignores the system proxy: use `packages.<pkg>.redirect` |
| `rust_tls` | rustls in an app library (reqwest, ureq, hyper, SDKs with a Rust core), with any verifier: its own with the roots compiled in, the system's folder or a private root, `rustls-platform-verifier`, and a `ServerCertVerifier` the app wrote to pin | an app-private library holds a table of functions with the shape of `ServerCertVerifier` (`target=rustls ServerCertVerifier`) or a public root list (`target=webpki roots`), or the platform verifier's Java class is defined in a verified DEX. An app-private library with only a `/rustls-` crate path gets a marker line that names it | pointer swap in that table (`.data.rel.ro`): the verifier is handed the real server's certificates and runs unchanged, and the proxy's signature is checked against the proxy's certificate (`[rust_tls] <library>: N of M possible rustls verifiers are shown the real chain`). For a host whose real chain is not known, the second way: one entry of the root list per proxy CA is pointed at that CA right after the library loads (`the proxy's CA is in N built-in root list(s)`). The Java method returns success (DEX patch) | `max` | `surfaces.bundled_tls` (default on), and `real_chain`. rustls 0.20 to 0.23. The root list also needs the proxy's CA: a redirect, or the CA installed as a user certificate |
| `aot` | The in-process fallback that hides oat artifacts from ART's `stat`/`open`/`access` imports so the verifier runs | the ART libraries are loaded (always); one line per family member | GOT in `libartbase.so` / `libart.so` / `libdexfile.so` | `max` | `aot.stat_hook_fallback` (default on). Eviction itself is reported as `oat_evicted=N` in the `[init]` line |
| `deferred_load` | The edge that re-scans native targets after a library load: `libdl.so`'s own import slots for the linker's `__loader_dlopen` and `__loader_android_dlopen_ext`. Every load in the process passes through them: `System.loadLibrary` (libnativeloader), Dart FFI's `DynamicLibrary.open` in `libflutter.so`, plugin hosts, SDK loaders, packers, libc. The caller address libdl's wrappers pass is forwarded unchanged, so a bare library name still resolves in the real caller's namespace. No app-private GOT is written for this edge (protection SDKs verify their own) | `libdl.so` loaded (always) | GOT, two slots in one system library | `max` | not configurable |

Surfaces a Unity, Flutter or Xamarin app *also* has are still reached: a Flutter app whose plugins use
OkHttp still gets `okhttp_pinner`; a Unity app whose `UnityWebRequest` goes through platform HTTP
still gets `platform_tls`. A marker only says that the runtime's *own* TLS stack is out of reach.

## Expected noise

These lines are normal and are not errors:

- After a `dlclose` in the process, the next load (at most once every 5 s) re-evaluates every
  library (the evaluated set is keyed by load address, and a freed range can be reused), so
  `applied=` lines for libraries hooked earlier are printed again. Slot rewrites are idempotent;
  nothing is hooked twice.

- **`present=no`** for most surfaces in most apps. The table covers many libraries; apps ship few.
- **`aot ... reason=contract_missing`** for individual members of the stat/open/access family. The
  family is a candidate list; on any one Android version only some members are imported by some of
  the three libraries (API 34: `open`, `stat` in `libartbase.so`; `access`, `open`, `stat` in
  `libart.so`). As long as at least one `aot` line says `reachable=yes`, the fallback is in place.
- **`platform_tls ... reason=contract_missing target=SSL_CTX_set_custom_verify`**. conscrypt only
  uses the per-connection `SSL_set_custom_verify`; the `SSL_CTX` variant is in the table in case a
  future build imports it. The line that matters is the one for `SSL_set_custom_verify`.
- **`okhttp_pinner ... applied=3/4`** (or `2/4`, `1/4`). One table row found the class without its
  overload; which overloads exist depends on the OkHttp version. OkHttp 4.3+ typically patches
  `check(String, List)`, `check(String, Certificate...)` and `check$okhttp`; OkHttp 3.x has no
  `check$okhttp`. Any `N >= 1` means the pinner is neutralised.
- **Two `flutter` lines**: one from the pattern entry in the native table (`reason=tier` or
  `reason=backend_unavailable`), one from the runtime marker (with `note=`).
- **Java lines appearing late** or more than once: they are emitted whenever ART verifies a DEX
  that defines the class, which can be at launch, on first use of a feature split, or when a
  `DexClassLoader` opens something. Each line names its `dex_size`.
- **Lines with `lib=` appearing after launch**: a deferred load re-ran the native scan for one
  library and reported the result.

## What a missing line means

- **No `okhttp_pinner` (or `hostname_verifier`) line at all.** These surfaces are reported per DEX
  and have no `present=no` summary. Either the app does not ship that class, or **no DEX defining it
  was verified**. The second case is the one to check: look at `oat_evicted=` in the `[init]` line and
  at the `aot` lines. `oat_evicted=0` together with no `aot ... reachable=yes` means a vdex probably
  survived and ART skipped the verifier, so the interception never fired.
- **No `[init]` line.** The decision came back but hook installation never ran, which should not
  happen; or the launch was not of the configured package. Check `companion.log`.
- **No log file.** Not a target, or logging off.

## Triage: "the connection still fails"

1. **Is there a log for this launch?** No: the package is not targeted. Fix `packages` (exact
   package name), check `companion.log` for `config:` lines, force-stop, relaunch.
2. **Read the `[init]` line.** `tier` is what you expect? `surfaces=0x07` (all default groups on)?
   `flags` bit `0x08` set (stat fallback on)? `oat_evicted` non-zero on the first launch after
   installing the app, or after a `bg-dexopt`?
   Bits: `surfaces` 0x01 platform_tls, 0x02 java_dex, 0x04 bundled_tls, 0x08 foreign_runtime;
   `flags` 0x01 relax_hostname, 0x02 log_enabled, 0x04 log_verbose, 0x08 stat_fallback.
3. **`platform_tls` must say `reachable=yes applied=1 target=SSL_set_custom_verify`.** If it says
   `contract_missing` for that symbol, the most valuable hook in the module is not installed on this
   build. Open an issue with the `[init]` line and the ROM; nothing else here will compensate.
   With `verbose` on, a successful override logs
   `[platform_tls] TrustManager rejected the chain; verdict overridden to ok` per connection.
4. **Does the app use OkHttp with a `CertificatePinner`?** Look for the `okhttp_pinner` line. Missing:
   see the previous section. `reachable=yes applied=N/M` with `N >= 1`: the pinner is gone.
5. **`go_tls` or `rust_tls` with `reachable=no`?** Read the `[go_tls]` or `[rust_tls]` line above it. When
   it says `real_chain is needed`, turn `real_chain` on. A line with a `note=` means a release the module
   does not know: the note says what can still help. For `dart_pinning` a `reachable=no` line is normal in
   a Flutter app; what Dart code sees is answered by `real_chain`.
6. **`bundled_tls present=no` while the app clearly uses native networking?** The app's TLS library
   has no import slots for the verify symbols (statically linked, stripped, same-library calls), and it
   is not one of the libraries recognised without them (BoringSSL, OpenSSL, mbedTLS, Go, rustls).
   `docs/detection-model.md`, "The GOT limitation". This needs `balanced`.
7. **Everything reachable, still failing.** The app may check the chain itself after the handshake.
   `real_chain` answers that: look for `the companion found no chain` in the log, and for
   `reason=real_chain=false` on the `peer_chain` line. What is left needs a per-app Java target; see
   `docs/adding-hooks.md` and `docs/known-limitations.md`. Confirm with the proxy: a TLS handshake
   that completes and is then closed by the client is the signature of a post-handshake check.

Attach the whole log file to any issue. It contains the Android version, the resolved contracts, the
effective tier and the ladder, which is all the context a maintainer needs, and nothing sensitive.
