# Reference: how it works, configuration, logging, building

The README covers installing the module and targeting a package. This file holds the rest of what
used to be there: the mechanism in one screen, the host table, every configuration key, the log
format, and the full build and test commands.

## How it works, in one screen

- A root **companion** inside the Zygisk daemon decides at each launch whether the package is a
  target, resolves its stealth tier, deletes the package's oat artifacts, and answers the app side
  with a fixed-size decision. The app process reads no files and no system properties of ours.
- **Platform TLS.** The GOT slot for `SSL_set_custom_verify` in conscrypt's `libjavacrypto.so` is
  rewritten so that conscrypt's certificate-verify callback is *wrapped*: the app's real
  `TrustManager` still runs with every side effect, and only a rejection is turned into "ok". This
  one edge reaches platform trust, Network Security Config pin-sets, TrustKit, hand-rolled
  `X509TrustManager`s, Volley, gRPC-over-OkHttp and anything else that validates through
  `javax.net.ssl`.
- **Java pinning that runs after the handshake** (OkHttp `CertificatePinner`). The `adler32` GOT
  slot in `libdexfile.so` is rewritten; when ART's `DexFileVerifier` checksums a DEX, the module
  patches the target methods in place and returns the checksum of the unpatched bytes. ART then
  verifies and compiles the patched method itself; the result is indistinguishable from a method
  that was written to do nothing.
- **App-bundled BoringSSL/OpenSSL** with exported symbols: GOT slots in the *calling* library
  (libcurl, gRPC, Qt, the app's own code) are rewritten; the provider's text is untouched.
- **Statically linked BoringSSL and OpenSSL** without import slots (Flutter, WebRTC, OpenVPN cores,
  an app's own build): one pointer in the library's own method table (`ssl_crypto_x509_method` for
  BoringSSL, the client `SSL_METHOD` for OpenSSL) is swapped in a data page. Still no executable
  bytes changed; the original verifier still runs.
- **Libraries loaded later.** Two import slots in `libdl.so` (the linker's `__loader_dlopen` and
  `__loader_android_dlopen_ext` entry points) re-run the native scan after every load, whether it
  came from `System.loadLibrary`, Dart FFI or an SDK's own `dlopen`. No app-private GOT is touched
  for this.
- **Oat eviction.** ART ignores DEX bytes for methods it has already AOT-compiled, and skips the
  verifier when a vdex exists. The companion deletes the package's `.odex/.vdex/.art` files before
  the app starts, so the DEX path works at all, at the cost of a slower launch.

Details, including the file-to-component map: [architecture.md](architecture.md). The ranking that
decides which primitive each surface uses: [detection-model.md](detection-model.md).

## Host tiers

The host module manager decides whether its own `libzygisk.so` is visible in the target's memory
map. With `hide.self_remap` the module hides its own mapping and then the host's library (the one
the host calls into the module from, when it lies under `/data/adb/`), which is how Zygisk Next's
`libzygisk.so` shows up in a process where a module stays loaded. Other modules' libraries are left
alone.

| Host | Our `.so` in `/proc/self/maps` | Tier |
|---|---|---|
| KernelSU + ZygiskNext | hidden (self-remap) | preferred |
| KernelSU-Next + Zygisk Next (tested) or NeoZygisk | hidden (self-remap) | preferred |
| KernelSU + ReZygisk (tested with a fork, BreZygisk) | hidden (self-remap) | preferred |
| APatch + Zygisk | hidden (self-remap) | preferred |
| Magisk 26+ (built-in Zygisk) | memfd mapping, hidden (self-remap) | degraded, documented |

This table is not a list of requirements. The module uses version 4 of the Zygisk API and nothing
specific to one implementation, so any Zygisk that offers that version should load it. Tested so far:
Zygisk Next and BreZygisk ([device-matrix.md](device-matrix.md#results),
[android-versions.md](android-versions.md)). Not yet tested: ReZygisk itself, NeoZygisk and the Zygisk
built into Magisk (26 and later).

## Nothing happens until you add a package

**The module is inert after installation.** The default config has an empty `packages` object, and
the module does nothing in any process until you name one. There is no denylist mode and no
"all apps" switch: a global mode would mean installing hooks in every process including
`system_server`, which is a bad idea on every axis this project cares about.

For every process that is *not* a configured target, the module asks the companion, receives
"not a target", and unloads itself before the app's code runs. It never attaches to `system_server`.

## Configuring

The package key is the app's package name exactly as it appears in `pm list packages`
(the module identifies the process by the basename of its data directory, so processes declared
with `android:process` still match on the package name).

### KernelSU and APatch: WebUI

Open the module in the manager and choose its WebUI. Search the installed apps by name or package
and tap one to target it; each targeted app opens to its tier override and its proxy redirect.
"Settings" holds the default tier and the surface toggles, "Logs" the log switches and a viewer with
coverage lines highlighted and a summary on top: which surfaces were reached, and which are present
but not reached and why. Press Save, then force-stop and reopen the app; nothing in the WebUI needs
a reboot.

App names, versions and icons come from `apps.dex`, a small helper the WebUI runs as root under
`app_process` (managers differ in what their WebView offers; APatch 11039 has no package API). It
caches one icon per app under the module's `webroot/icons/`. If it fails, the list falls back to
bare package names from `pm list packages`.
The WebUI runs in the manager's WebView through `ksu.exec` (APatch is API-compatible), which already
has your root context; there is no additional authentication because none is available.

### Magisk: edit the JSON over adb

The Magisk app has no module WebUI. Write the file on your workstation and push it:

```sh
cat > config.json <<'EOF'
{
  "version": 2,
  "stealth": "max",
  "packages": {
    "com.example.app": {}
  },
  "log": { "enabled": true }
}
EOF
adb push config.json /data/local/tmp/ph-config.json
adb shell su -c 'cp /data/local/tmp/ph-config.json /data/adb/pinning_haters/config.json && chmod 600 /data/adb/pinning_haters/config.json && rm /data/local/tmp/ph-config.json'
adb shell am force-stop com.example.app
```

The companion re-reads the file on every app launch, so there is nothing to reload and no reboot;
force-stop the target and start it again. If the file is unreadable or not a JSON object, the
companion falls back to the inert defaults and writes the reason to
`/data/adb/pinning_haters/log/companion.log`. Comments (`//`, `/* */`) are tolerated.

## Configuration reference

The complete schema is `examples/config.example.json`:

```json
{
  "version": 2,
  "stealth": "max",
  "packages": {
    "com.example.targetapp": {},
    "com.example.hardened": { "stealth": "balanced" },
    "com.example.ignoresproxy": { "redirect": "192.168.1.10:8081" },
    "com.example.oddports": { "redirect": "192.168.1.10:8081", "redirect_ports": [8443, 9443] },
    "com.example.straighttoproxy": { "redirect": "192.168.1.10:8081", "relay": false },
    "com.example.noextraconnection": { "redirect": "192.168.1.10:8081", "real_chain": false },
    "com.example.mutualtls": { "export_client_cert": true },
    "com.example.goapp": { "redirect": "192.168.1.10:8081", "trust_proxy_ca": true }
  },
  "real_chain": true,
  "real_chain_proxy": "",
  "relax_hostname_verification": false,
  "surfaces": {
    "platform_tls": true,
    "java_dex": true,
    "bundled_tls": true,
    "foreign_runtime": true
  },
  "aot": {
    "evict_oat": true,
    "stat_hook_fallback": true
  },
  "hide": {
    "self_remap": true
  },
  "log": { "enabled": false, "verbose": false }
}
```

| Key | Type | Default | Meaning |
|---|---|---|---|
| `version` | integer | `2` | Schema version. Any other value is noted in `companion.log`; the file is still parsed. |
| `stealth` | `"max"` \| `"balanced"` \| `"compat"` | `"max"` | Global tier ceiling. Every target carries a `min_tier`; only targets at or below the ceiling are installed. See [stealth-tiers.md](stealth-tiers.md). |
| `packages` | object | `{}` | Package name → per-package options. An empty value `{}` means "target with the global settings". Empty object: the module is inert. |
| `packages.<pkg>.stealth` | tier string | inherits `stealth` | Replaces the global ceiling **for that package only**, in either direction. |
| `real_chain` | bool | `true` | Show targeted apps the server's *real* certificate chain instead of the proxy's, so pinning an app wrote by hand passes while its traffic still goes to the proxy. The root companion reads each chain with one connection of its own to the server, about once an hour per server. See [Showing the app the real chain](#showing-the-app-the-real-chain-real_chain). |
| `packages.<pkg>.real_chain` | bool | the global value | The same for one package; `false` opts that app out. |
| `real_chain_proxy` | `"<ipv4>:<port>"` | unset | An HTTP proxy (CONNECT) the companion fetches real chains through, for a phone that cannot reach the servers itself or when the fetch should leave from another address. A plain forwarding proxy, not the interception proxy. |
| `packages.<pkg>.redirect` | `"<ipv4>:<port>"` | unset | Send that package's TCP 80 and 443 to a proxy with a firewall rule on its uid, for apps that ignore the system proxy. Off unless set. See [Apps that ignore the system proxy](#apps-that-ignore-the-system-proxy). |
| `packages.<pkg>.trust_proxy_ca` | bool | automatic | The proxy's CA joins the system CA folders *as this app sees them* (a `tmpfs` in the app's own mount namespace, before any app code runs). For stacks that read those files themselves rather than asking Android (Go, some Rust) when `real_chain` cannot answer them. Unset: on when the app ships `libgojni.so` and `real_chain` is off. The CA comes from the proxy (the root it sends after the certificate it makes up), or from the user CA store. See [The proxy's CA for system-store apps](#the-proxys-ca-for-system-store-apps-trust_proxy_ca). |
| `packages.<pkg>.export_client_cert` | bool | `false` | Mutual TLS: when the app presents a client certificate, save the certificate chain and its private key to `/data/adb/pinning_haters/client_certs/<package>/<host>-<hash>.pem` (root, 0600). Only for keys that exist in the app's memory; a key in the Android Keystore cannot be exported and the log says so. See [Client certificates](#client-certificates-export_client_cert). |
| `packages.<pkg>.redirect_ports` | array of port numbers | `[]` | Further TCP ports of that package sent to the same proxy, for an API that is not on 80 or 443 (up to 16). Only with `redirect`. Shown in the launch log as `redirect=<ip:port>+8443,9443(relay)`. |
| `packages.<pkg>.relay` | bool | `true` | How the redirected connections reach the proxy. `true`: through a relay in the root companion that asks the proxy for each destination with `CONNECT`, so any HTTP proxy works as it is. `false`: the firewall sends them to the proxy untouched, and the proxy must accept direct connections (Burp: "Support invisible proxying"). Only with `redirect`. See [The relay](#the-relay). |
| `relax_hostname_verification` | bool | `false` | Also neutralise hostname verifiers: every class in the app's code that implements `HostnameVerifier.verify(String, SSLSession)`, whatever it is called (OkHttp's, Apache's, the app's own), plus the internal forms of OkHttp and of an app-bundled Apache `AbstractVerifier`. Not `HttpsURLConnection`'s default verifier, which is bootclasspath. Hostname verification is not pinning; a proxy presenting a certificate for the right host does not need this. |
| `surfaces.platform_tls` | bool | `true` | The conscrypt `custom_verify` wrap. |
| `surfaces.java_dex` | bool | `true` | DEX patching at verification time. `okhttp_pinner` and `hostname_verifier` depend on it. |
| `surfaces.bundled_tls` | bool | `true` | TLS that is not Android's `javax.net.ssl`: GOT hooks for app-shipped `libssl`/`libcrypto`, `libmbedtls` and `libwolfssl` consumers and for libcurl's pin, pointer swaps in the tables of a linked-in BoringSSL (Flutter's `libflutter.so` too), OpenSSL, mbedTLS, Go's `crypto/tls` and Rust's rustls, Android's own `HttpEngine`, and BouncyCastle and Ktor (these two, and `rustls-platform-verifier`, also need `java_dex`). |
| `surfaces.foreign_runtime` | bool | `true` | Runtimes that are not Java: Unity (`unity_il2cpp`: `UnityWebRequest`'s trust check, every `CertificateHandler`, .NET TLS connection and BouncyCastle TLS client accepts). Xamarin.Android's own TLS (`xamarin_mono`): the C# callback's rejection is overridden. Flutter pin plugins are Java and live under `java_dex`. |
| `aot.evict_oat` | bool | `true` | The companion deletes the package's oat artifacts before replying. Required for the DEX path to work across `bg-dexopt`; see [known-limitations.md](known-limitations.md) for the startup cost. |
| `aot.stat_hook_fallback` | bool | `true` | In-process GOT hooks on the `stat`/`open`/`access` imports of ART's libraries return `ENOENT` for oat artifacts under `/data`. Covers read-only paths, unusual layouts and DEX opened mid-run. |
| `hide.self_remap` | bool | `true` | After hooking, re-map this module's own pages into anonymous memory so `/proc/self/maps` no longer shows its path. Same addresses. Then the same for the Zygisk host's own library (Zygisk Next's `libzygisk.so`, which stays mapped by path in a process where a module stays loaded), found by where the host called into the module from. See [threat-model.md](threat-model.md). |
| `log.enabled` | bool | `false` | Write a per-launch log file (below). |
| `log.verbose` | bool | `false` | Include `DEBUG` lines (per-method patch results, each hidden oat path, each overridden verdict). |

Unknown keys are ignored. A key with the wrong type falls back to its default and is noted in
`companion.log`; the rest of the file still applies.

## Logging

Logging is **off by default** and goes nowhere an app can read. Log records travel from the app
process over the companion socket; the companion writes
`/data/adb/pinning_haters/log/<package>-<YYYYMMDD-HHMMSS>.log`, root-owned, mode 0600, one file per
launch. Nothing is written to logcat or `/sdcard`: both are readable by the app itself and a greppable
indicator is cheaper to check than any hook-detection technique. Companion-side notes (config errors)
go to `companion.log` in the same directory. Rotation runs at the start of each logging session:
files older than 7 days are deleted, and the directory is capped at 100 MB, oldest first.

With logging on, the module creates a pipe before specialization and hands the read end to the
companion; the write end stays open for the app's lifetime so class-load-time DEX patches and
deferred library loads can still report. It is one extra file descriptor in the target process. (The
Zygisk companion socket itself cannot be used after specialization: it carries zygote's SELinux label
and the app domain may not write to it.) With logging off, no descriptor of ours survives
`preAppSpecialize`.

Read the latest log:

```sh
adb shell su -c 'ls -t /data/adb/pinning_haters/log | head -5'
adb shell su -c 'cat /data/adb/pinning_haters/log/<file>'
```

Line format: `[YYYY-MM-DD HH:MM:SS.mmm] [LEVEL] text`, levels `DEBUG`, `INFO`, `WARN`, `ERROR`.
The first line of every file comes from the companion itself:
`[companion] package=<pkg> process=<name> uid=<uid> oat_evicted=<n>`.

### Reading a coverage line

The `[init]` line and the `[coverage]` lines are the ones that matter when a bypass does not work:

```
[2026-10-24 12:00:01.123] [INFO ] [init] pinning-haters v0.2.0 api=34 build=Google/14/2024-05-05 tier=max surfaces=0x07 flags=0x0a oat_evicted=2
[2026-10-24 12:00:01.125] [INFO ] [coverage] surface=platform_tls present=yes reachable=yes applied=1 style=got target=SSL_set_custom_verify
[2026-10-24 12:00:01.126] [INFO ] [coverage] surface=java_dex present=yes reachable=yes applied=1 style=got target=adler32
[2026-10-24 12:00:01.130] [INFO ] [coverage] surface=flutter present=yes reachable=yes applied=1 style=pattern target=ssl_crypto_x509_session_verify_cert_chain lib=libflutter.so
[2026-10-24 12:00:02.410] [INFO ] [coverage] surface=okhttp_pinner present=yes reachable=yes applied=3/4 dex_size=8482816
```

`present=yes reachable=yes` means the surface was found and hooked. `present=yes reachable=no` is the
line to act on: it names the `reason` and, when a higher tier would help, the `required_tier`.
`present=no` lines are normal; most apps ship few of the libraries in the table. The full field
reference, the surface-to-tier table and a triage walkthrough are in [coverage.md](coverage.md).

## Proxy CA

For **targeted packages, no CA installation is needed.** The conscrypt wrap accepts any chain the
proxy presents, and the bundled-TLS hooks disable verification outright. The hostname in the proxy's
certificate still has to match, which any interception proxy does by construction. The exception is
a stack that reads the system CA files itself (Go): for those, `trust_proxy_ca` puts the
proxy's CA in that one app's view of the system CA folder, automatically
([below](#the-proxys-ca-for-system-store-apps-trust_proxy_ca)).

For broad interception of apps you have *not* targeted, install your proxy's CA as a **system CA**
with a dedicated CA-certificate module. That is outside this module's scope: it changes what every
app trusts, not one targeted app.

## Apps that ignore the system proxy

Flutter (`dart:io`) and most native TLS stacks never read the Android proxy setting, so the bypass
works and the proxy still sees nothing. For those packages, set `redirect`:

```json
"packages": { "com.example.app": { "redirect": "192.168.1.10:8081" } }
```

At the app's next launch the root companion installs firewall rules for that app's uid:

- **TCP 80 and 443** go to a small relay in the companion, which passes them on to your proxy the
  way a browser with a proxy setting does ([below](#the-relay)). An ordinary proxy listener is
  enough; it needs no special mode.
- **UDP 443** goes to a closed local port, so HTTP/3 fails the way it does against a server without
  QUIC and the app falls back to TCP.
- **IPv6 80 and 443** are refused, so the app falls back to IPv4. The proxy address is IPv4 only.

Nothing changes inside the app: no hook, no descriptor, and its sockets still report the real server
address. The rules follow the config at each launch of that package: change the address or remove
the key, force-stop the app, start it again. A reboot clears every rule. Other ports are untouched.

What to know before turning it on:

- If the proxy is unreachable, the app has no HTTP or HTTPS at all until the key is removed.
- Everything the app sends to those ports goes to the proxy, including the traffic of SDKs that
  must not be intercepted (attestation, anti-fraud). When such a host makes the app refuse to
  work, let it through on the proxy side: in Burp, add it under TLS pass-through.
- A connection to an address that does not exist now succeeds (the proxy answers). An app that
  probes for exactly that can notice; see [threat-model.md](threat-model.md).
- On kernels without IPv6 NAT the IPv6 UDP block is a plain reject, which the app sees as `EPERM`,
  the same error Android's own firewall produces.
- The per-launch log shows the outcome on its first line: `redirect=<ip:port>(relay)`,
  `redirect=<ip:port>` (sent straight to the proxy, `relay: false`), `redirect=<ip:port>(no relay)`
  (the relay could not start, so the same as `false`), `redirect=off` or `redirect=failed` (details in
  `companion.log`).

### The relay

An app that ignores the proxy setting opens a connection to its server and starts talking. Handed
that connection as it is, a proxy has to guess where it was going, usually from the server name in
the TLS handshake; one without a transparent mode cannot do it at all. The relay removes the guess:

1. The firewall rule sends the app's connection to the relay instead of the server.
2. The relay asks the kernel where the connection was really going, and reads the first bytes for
   the host name (the TLS server name, or the `Host` header of plain HTTP).
3. It sends the proxy `CONNECT <host>:<port>` and from then on only copies bytes. When the app sent no
   name, it asks for the address.

So connections to a bare address, ports other than 80 and 443, and HTTP/2-only clients such as gRPC
reach the proxy with their real destination. A proxy that answers `CONNECT` with an error gets the
connection once more without it, so a listener that only does invisible proxying keeps working.

With `log.enabled`, `companion.log` gets a line for each redirected connection that went nowhere;
with `log.verbose`, for every one:

```
relay: com.example.app: api.example.com:443 (203.0.113.7, tls h2,http/1.1): up 1893, down 5210, 12s, closed by the app
```

| End of the line | What it usually means |
|---|---|
| nothing more | Traffic went both ways. |
| `the proxy sent nothing back` | The proxy accepted the connection and dropped it: often an error between the proxy and the server. |
| `the app left before the handshake was finished` | The app refused the certificate, or gave up on a slow proxy. |
| `the app left after the handshake without a request` | The app's own check refused the certificate, or it was a spare connection. Many apps open two and use one, so this alone is not a failure. |

The relay sees only how many bytes went each way, so these are hints, not verdicts. It listens on a
random loopback address and port, one per app, and hangs up on anything that did not come through the
firewall rule. If the companion process dies, the app has no HTTP or HTTPS until its next launch.

## Showing the app the real chain (`real_chain`)

On by default for every targeted app; verified on Android 11, 13 and 16. Some apps pin in their own code after the handshake: they
read `getPeerCertificates()` and compare key hashes with a list. No library entry point exists for
that, so instead of patching the check, `real_chain` changes what it reads.

- conscrypt's `libjavacrypto.so` gets the peer chain from one import, `SSL_get0_peer_certificates`.
  Its slot is rewritten (surface `peer_chain`, `max`); the replacement returns the real server's
  chain for the connection's host name (SNI). BoringSSL still checks the proxy's signature inside
  `libssl.so`, which never goes through that slot.
- The root companion fetches the chain: a direct TLS handshake from outside the app's uid (so the
  `redirect` rule does not catch it) to the same host name, using the platform BoringSSL. Cached for
  an hour in the companion, and for the life of the process in the app.
- With `redirect`, the fetch starts as soon as the app opens a connection, next to the proxy's own
  connection to the server, and the fetches for several servers run side by side. This includes servers
  that only a WebView talks to. Without `redirect` it starts when the app first looks at the certificates.
- The first connection to a server still waits for the fetch when the proxy answers faster than the
  server does. Measured on a link with 0.2 s to the server: 1.0 to 1.2 s once per server, then nothing.
- The request goes down a pipe like log records. The answer is written into the app's own memory
  with `process_vm_writev`, because SELinux denies the app domain reading a zygote-created pipe
  (`avc: denied { read } ... tcontext=u:r:zygote:s0 tclass=fifo_file`). The target pid comes from
  the Zygisk socket's peer credentials, never from the request, and nothing is written once that pid
  no longer runs as the app's uid.

**Statically linked BoringSSL** (dart:io inside `libflutter.so`, and any app-private library the
`static_boringssl` swap reaches) gets the same result by another route, because nothing there is
exported. BoringSSL parses the peer chain into the session in one function,
`SSL_X509_METHOD::session_cache_objects`, a member of the RELRO table whose verify member the
module already swaps. Its replacement points the session's raw chain at the real server's for the
length of that one call, so BoringSSL itself parses the real certificates, then puts the proxy's
back. Dart's `X509Certificate` (`response.certificate`, `badCertificateCallback`) and the chain
verifier then see the real chain. The session has no host name on the client side, so the host is
read from the proxy's own leaf (the first DNS name in its subjectAltName), and the port is taken
to be 443. The session's layout is not trusted blindly: `certs` is found as the word before the
one holding the table's address, every pointer is read with a call that fails instead of
faulting, and the leaf must be well-formed DER, or the chain is left as served.

**A Conscrypt the app brings along** (its own copy, or the one Play services installs) has BoringSSL
linked in, but its Java side reads the peer's certificates through one native method,
`SSL_get0_peer_certificates`. The library registers its native methods from a table in its data pages;
that method's entry is changed after the library is loaded and before it registers them. The host and
port are found as for a static BoringSSL.

**A WebView** keeps the server's certificate in Chromium's own code and hands it to the app as bytes.
`WebView.getCertificate()` and the `SslError` of `onReceivedSslError` both turn those bytes into an object
with Android's certificate parser, `d2i_X509_bio`, an import of `libjavacrypto.so` that is rewritten. The
real server's certificate is given back only on the main thread, the one an app may use a WebView from,
and only for a certificate the proxy's CA issued; Chromium's own check runs on other threads and keeps
seeing the proxy's. The proxy's CA is found as for `trust_proxy_ca`: through `redirect`, or among the
certificates installed by the user. If it is only in the system store and there is no `redirect`, nothing
is changed. The first question about a host waits for the companion on the main thread.

**Go and Rust** check certificates in code that is compiled into the app, with nothing exported. Both still
reach that code through tables of functions, which are data, and the module changes entries there
(surfaces `go_tls` and `rust_tls`). The app's own check then runs unchanged on the real server's
certificates: its list of trusted roots, the host name, and any pin it wrote. One thing cannot be shown
that way. The proxy signs the handshake with its own key, so for that one step the proxy's certificate is
put back. In Go this holds for `crypto/tls` in Go 1.18 and later, in Rust for rustls 0.20 to 0.23. The host is
read from the proxy's certificate and the port is taken to be 443. Without
`redirect`, an app with several first connections at once waits for the fetches in turn.

**Connections to a bare address** carry no server name. The host is then the first IPv4 address the
proxy's certificate lists, which is the address the app dialled or, when the proxy copied the real
certificate's list, one that the same certificate covers.

What each stack gets:

| Stack | With `real_chain` |
|---|---|
| Java/Kotlin on the platform provider: `HttpsURLConnection`, OkHttp (so Retrofit and React Native), Volley, TrustKit, a hand-written check on `getPeerCertificates()`, the platform `TrustManager` called after the handshake (`X509TrustManagerExtensions`, OkHttp's chain cleaner) | real chain |
| Flutter (dart:io), other static BoringSSL using the x509 method table | real chain |
| Conscrypt bundled by the app, or installed by Play services | real chain; the one from Play services is not yet seen on a device |
| WebView: `getCertificate()`, and the certificate in `onReceivedSslError` | the real server's certificate, taken from port 443. Not when the app installed Play services' security provider, whose copy of Conscrypt then does the parsing |
| Cronet, `HttpEngine` | nothing to do: their API does not show certificates to the app, and their own pins are switched off |
| OpenSSL/BoringSSL the app ships as shared libraries (`libssl.so` next to libcurl, gRPC or the app's own code): the certificate getters a native pin check calls, `SSL_get_peer_certificate`, `SSL_get1_peer_certificate`, `SSL_get0_peer_certificate`, `SSL_get_peer_cert_chain`, `SSL_get0_verified_chain` | real chain, as X509 objects parsed by the bundled library's own `d2i_X509` |
| OpenSSL linked into the app's own library, also together with libcurl (whose pinned-key check then sees the real server's key) | real chain, when `static_openssl` reaches the library, which means the build kept its exports. `SSL_get0_verified_chain`, and checks made while the handshake is still running, see the proxy's |
| Go (`crypto/tls`), Rust (rustls), pins in their own callbacks and after the handshake | real chain |
| BoringSSL linked statically and used through its custom-verify API, mbedTLS, wolfSSL, Unity, Mono | not yet; the existing overrides still apply where they exist |

The fetch is the feature's one cost: the phone connects to each server itself, outside the
interception proxy, and the server sees that connection. `real_chain_proxy` sends the fetch through a
plain HTTP proxy instead, which also serves a phone that has no route to the servers. A failed fetch
is tried again after ten seconds, so one slow moment costs the app one request and not the server. The
wait for a server that is not there is kept short in two ways: a server that made the app wait twice is
tried again after two minutes, and after three servers in a row that could not be reached nothing is
fetched for two minutes. So a phone with no internet of its own does not make every first connection wait.

Other limits: engine sockets carry no fd, so their port is assumed to be 443. The companion looks
names up with the phone's own resolver, so a name only the app can resolve (its own DNS over HTTPS, a
hard-coded address) has no chain to fetch. If the companion cannot reach the
server, the log says `the companion found no chain` and the proxy's chain stays visible, so the
existing overrides still apply. The server sees one extra handshake from the device per host.

## The proxy's CA for system-store apps (`trust_proxy_ca`)

Turning off pinning makes an app accept any certificate wherever the module reaches the check. Some
stacks never ask Android: Go, and Rust with `rustls-native-certs`, read the system CA folder directly.
`real_chain` answers them with the real server's certificates. When it is off, or the app was built with a
release the module does not know, they reject a proxy whose CA is only a user CA, and this key is the way
in.

The companion fixes what they read, for that app only. Right after specialization the app asks
for it and waits; the companion stages a copy of each system CA folder plus the proxy's CA, mounts a
`tmpfs` over the folder inside the app's mount namespace, copies the files in, copies the folder's
SELinux label onto them, and remounts it read-only. The CA is read from the proxy itself, a TLS
handshake with the redirect address ending in the proxy's self-signed root; without a redirect, the
user CA store is used. Nothing changes on disk or for any other app.

It turns itself on only for gomobile's `libgojni.so` with `real_chain` off, because it costs a trace: one
`tmpfs` line in that app's `/proc/self/mountinfo`. Set the key by hand in two cases:

- **A Go or Rust library of a release the module does not know**, or any of them with `real_chain` off. The
  log's `go_tls` or `rust_tls` line says when the key may help.
- **A Unity game that still refuses the proxy.** Unity's `UnityWebRequest` builds its list of trusted roots
  from the same folder, but the module turns off its check (`unity_il2cpp`), so it normally needs nothing.
  When that check is not found the log says so and names this key. The same goes for a game with
  `surfaces.foreign_runtime` turned off.

It only adds trust. A pin the app wrote itself still compares the certificate.

Measured on the K20 with the proxy CA removed from the system folder: a Unity game's requests go through
with the defaults and without a mount, and with this key alone when `foreign_runtime` is off.

## Client certificates (`export_client_cert`)

Some servers require a certificate from the client (mutual TLS). With pinning off the proxy can
impersonate the server to the app, but it cannot impersonate the app to the server without the
app's certificate and key.

conscrypt hands both to BoringSSL in one call, `SSL_set_chain_and_key`, an import of
`libjavacrypto.so`. With logging on, the module wraps that call (surface `client_cert`) and the log
says `the app presents a client certificate` the first time each certificate is used: the usual
unexplained reason an unpinned app still gets nothing from the server. With `export_client_cert`
the chain and the PKCS#8 key go to the companion, which writes one PEM file per certificate. Turn it
into what the proxy wants:

```sh
adb shell su -c 'cat /data/adb/pinning_haters/client_certs/<package>/<file>.pem' > client.pem
openssl pkcs12 -export -in client.pem -out client.p12      # Burp: Settings > Network > TLS > Client TLS certificates
```

The app only presents its certificate to a server that asks for one, and an interception proxy
normally does not ask. Capture it with the redirect off (the app talks to the real server), then
turn the redirect back on. A proxy that can request client certificates (mitmproxy's
`request_client_cert`) also triggers it.

A key generated in or imported into the Android Keystore is used through the keystore and never
exists in the app's memory. The log then says the key cannot be exported, no file is written, and no
proxy can present that certificate. Bundled TLS stacks and Flutter are not covered by this export.

## Building

Requirements: Android NDK r26d or later (r27c is what the module has been built with), CMake 3.22+,
`python3`; Ninja is used when it is on `PATH`. The WebUI's app-list helper (`module/apps/Apps.java`)
needs `javac`, an `android.jar` (`ANDROID_JAR`, or the newest platform under `ANDROID_HOME`) and d8
(`D8`, `R8_JAR`, or `ANDROID_HOME` build-tools).

The flashable zip in one command:

```sh
export ANDROID_NDK_HOME=/path/to/android-ndk-r27c   # or ANDROID_NDK_ROOT
tools/package.sh                                    # version from module/module.prop
tools/package.sh v0.2.1                             # or name the version explicitly
```

It configures and builds `module/jni` for arm64-v8a (MinSizeRel, API 30), strips the library, stages
`module.prop`, `customize.sh`, `service.sh`, `config.default.json`, `META-INF/`, `webroot/`,
`apps.dex` and `zygisk/arm64-v8a.so` under `build/pkg/`, writes `build/pinning-haters-<version>.zip` and prints its
SHA-256. Flash that zip from the root manager, or push only the library to a test device with
`PH_DEVICE=<serial> tools/device_test.sh install build/pkg/zygisk/arm64-v8a.so`, which replaces it
through a new inode and reboots.

The underlying build, if you want the library alone:

```sh
cmake -S module/jni -B build/arm64 \
  -DCMAKE_TOOLCHAIN_FILE=$ANDROID_NDK_HOME/build/cmake/android.toolchain.cmake \
  -DANDROID_ABI=arm64-v8a -DANDROID_PLATFORM=android-30 -DANDROID_STL=c++_static \
  -DCMAKE_BUILD_TYPE=MinSizeRel -DPH_VERSION=v0.2.0
cmake --build build/arm64
```

The CMake file refuses any ABI other than arm64-v8a. The `PH_DEBUG_LOGCAT` option additionally
prints log lines to logcat for debug builds; never ship a build with it on. CI (`contract.yml`)
builds the same zip on every push and attaches it as the `pinning-haters-module` artifact. Pushing a
`v*` tag runs `build.yml`: it builds the zip from the tagged commit, publishes a GitHub release named
`pinning-haters <tag>` with the SHA-256 in its notes, and commits the new `zipUrl` to
`module/update.json` on `main`.

Host-side tests (no device needed; need `javac` and `d8` via `D8`, `R8_JAR` or `ANDROID_HOME`):

```sh
tests/run_host_tests.sh
```

ELF contract check against reference libraries (needs `curl`, `python3`, `debugfs`, `readelf`; see
[android-versions.md](android-versions.md)):

```sh
tools/pull_reference_libs.sh 34
tools/check_elf_contracts.sh 34
```

On-device checks, the manual matrix and the release checklist: [testing.md](testing.md).
