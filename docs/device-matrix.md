# Device matrix: checking a phone the module has not seen

`tools/device_matrix.py` runs the fixture apps through every configuration and compares each verdict
with what that configuration should produce. A cell that differs is the finding; nothing else has to
be known about the module. Run it on every new phone, Android version or root manager, and paste the
table below.

## Procedure

1. Install the module zip, reboot, and enable adb. The phone needs working internet of its own, and
   an interception proxy it can reach; an ordinary listener is enough.
2. Download the fixtures from the newest `fixtures-*` release (`testapp.apk`, `flutterapp.apk`,
   `unityapp.apk`, checked against its `SHA256SUMS`), or build them. A fixture already on the phone
   with another signature is uninstalled and replaced by the matrix. Building:
   - `tests/test-app/build_manual.sh` (see its README for what adds the OpenSSL, mbedTLS, Rust and Go checks).
   - `tests/flutter-app/build.sh` (needs the Flutter SDK; the matrix writes the test host's current
     pin into the app, so a built APK does not go stale).
   - The Unity fixture: built once with the Unity Editor (`tests/unity-app/README.md`); its checks
     use pins that match no key, so the APK never goes stale.
3. Optional, for the two mutual-TLS checks: `OPENSSL_DIR=... tests/test-app/mtls/serve.sh start`.
4. Run:

   ```sh
   PH_DEVICE=<serial> tools/device_matrix.py --proxy <proxy-ip:port> \
       --testapp tests/test-app/build-manual/app-debug.apk --flutterapp <flutter apk> \
       --unityapp <unity apk> --out docs/device-matrix.md
   ```

   When the phone has no internet of its own, add `--fetch-proxy <ip:port>` (a plain HTTP proxy):
   the `proxy+real_chain` column then runs, the two direct columns stay pending.

The phone's `config.json` is put back at the end. Scenarios that cannot run (no proxy, no internet on
the phone) are printed as `pending`, never as failures.

## Real apps

The fixtures say whether each mechanism works; `tools/app_survey.sh` says what a real app is made
of. It targets a list of installed apps, launches each one, and prints the surfaces the module
patched or could not reach, the servers whose real chain it fetched, the number of connections sent
to the proxy, and the two usual reasons for silence (excluded by the root manager; gone seconds
after launch). Whether the app's API is then readable is a look at the proxy's history.

```sh
PH_DEVICE=<serial> tools/app_survey.sh <proxy-ip:port> 40 <package> <package> ...
```

## Publishing the fixtures

`.github/workflows/fixtures.yml` does it: push a tag named `fixtures-YYYY-MM-DD` on the commit to
publish, and CI builds `testapp.apk` and `flutterapp.apk` from it and creates the tag's release
with them, `unityapp.apk` and `SHA256SUMS`.

```sh
git tag fixtures-YYYY-MM-DD && git push origin fixtures-YYYY-MM-DD
```

The Unity app needs the Unity Editor and is not built by CI: CI carries `unityapp.apk` over from the
newest earlier fixtures release. When the Unity fixture changed (and for the first release), push
the tag, upload the new `unityapp.apk` to the release CI created (Releases, edit, attach), then
re-run the job (Actions, the run, "Re-run all jobs"): an `unityapp.apk` already on the tag's release
wins, and `SHA256SUMS` is rewritten. Fixtures releases are marked as pre-releases, so GitHub shows
the module's newest release as the latest one. The APK files are never committed.

## What the checks stand for

| check | the kind of app it represents |
|---|---|
| `custom_trustmanager`, `nsc_pins`, `untrusted_chain` | Java/Kotlin on Android's TLS: custom trust code, Network Security Config pins, a chain the phone does not trust |
| `okhttp_pinner`, `okhttp_real_pins` | OkHttp's pinner (Retrofit, React Native); the second with the server's real pins |
| `post_handshake_digest` | pinning written by hand in Java after the connection is up |
| `static_openssl`, `static_openssl_pins`, `dynamic_openssl` | native code over OpenSSL: built into the app's library, without and with keys pinned by hand, or shipped as shared libraries and pinned by hand |
| `static_mbedtls` | native code over an mbedTLS built into the app's library, with its functions hidden |
| `bundled_conscrypt`, `bundled_conscrypt_pins` | Java/Kotlin over a Conscrypt the app brings itself, without and with keys pinned by hand |
| `rust_roots` | Rust (rustls) that trusts only the public root list compiled into its library |
| `rust_pins` | Rust (rustls) with a verifier of the app's own that pins the server's keys |
| `go_pins` | Go (`crypto/tls`, as in gomobile apps) with keys pinned in Go |
| `cronet_pins` | embedded Cronet with its own pins enforced |
| `http_engine_pins` | the same through Android's own Cronet, `HttpEngine`; SKIP where the phone has none. Android 14 always has it, 13 when its system modules are up to date |
| `webview` | a WebView page behind a chain the phone does not trust |
| `webview_certificate` | an app that reads `WebView.getCertificate()` and wants the real server's |
| `client_cert`, `client_cert_keystore` | mutual TLS with a software key and with a keystore key |
| `dart_post_handshake`, `dart_bad_cert_callback` | Flutter: pinning written in Dart, both recipes |
| `unity_system_trust`, `unity_cert_handler` | Unity's `UnityWebRequest`: trust from the system CA folder, and a C# `CertificateHandler` pin |
| `dotnet_system_trust`, `dotnet_callback`, `dotnet_sslstream`, `dotnet_servicepoint` | .NET's own networking in a Unity game, with each kind of validation callback |
| `unity_ca_mounted` | not a request: whether `trust_proxy_ca` mounted the proxy's CA for the game. The matrix asks for the mount in the `proxy` column only; the FAIL in the others shows that a game which did not ask has a clean mount list |
| `csharp_tls_bouncycastle` | TLS written in C# (BouncyCastle, as some Unity HTTP plugins ship it) with a pin in `NotifyServerCertificate` |

## Pending checks

Implemented, not yet seen working on a device of that kind. Each line is something the matrix (or the
named app) settles.

| What | Status |
|---|---|
| `real_chain` on Android 12, 14 and 15 | Verified on 11, 13 and 16. The import it hooks exists on the API 31, 33, 34, 35 and 36 reference images (`tools/check_elf_contracts.sh`). Behaviour unverified. |
| `real_chain`, the redirect and the client-certificate export on Magisk | Verified on APatch and KernelSU. The companion writes into the app's memory and runs `iptables`; whether Magisk's SELinux domain allows both is unverified. |
| Static BoringSSL real chain on other engines | Verified on Flutter 3.50.3 and one older engine. The session layout is discovered at run time and refused when it does not match. |
| Cronet from Google Play Services | Both patches fit the files of version 160 on the host: its Java verifier and the native pin method. Never run on a phone; the test phone's Play Services did not have the module. |
| The relay on Android 17 | Android 17 asks for a [permission before an app reaches the local network](https://developer.android.com/privacy-and-security/local-network-permission). The redirected app dials the real server and the firewall sends it to a loopback address, so the check should not see a local one, but nobody has run it. `"relay": false` is the way round. |
| The relay on Magisk | Verified on APatch and KernelSU. The companion must be allowed to listen on a loopback address and to connect out in Magisk's SELinux domain. When it cannot listen, the launch log says `(no relay)` and the traffic goes straight to the proxy as before. |
| A relocated OkHttp with a certificate transparency interceptor | The interceptor patch needs OkHttp's own `Interceptor.Chain` name; with a relocated one it reports `no_callee`. The other half of that surface does not depend on it. |
| OkHttp 2 rows | Patch correctly in the fixture; no real app with them was at hand. |
| .NET (MAUI, Xamarin) | No fixture, never run on a phone. .NET 6 and later go through Android's TLS; the pieces are covered, and code built on `SslStream` depends on `real_chain`. Old Xamarin.Android with its own TLS is covered by `xamarin_mono`, tested on the host with stand-in libraries. |
| Client certificate through a proxy that requests one | Only the direct capture was exercised. |
| Hiding the host's library on Magisk | Verified with Zygisk Next 1.4.5 on APatch, 1.5.0 on KernelSU-Next (with its own setting for anonymous memory on) and a ReZygisk fork on KernelSU. Magisk maps modules from a memfd, not from `/data/adb`; whether its own library shows a path there is unverified. |
| Embedded Cronet 143 and later | The fixture uses Cronet 119. The Java verifier of Cronet 143, of WebView and Chrome 159, and of a minified app with Cronet 143 patches correctly on the host. Never run on a phone. Build the fixture with a current Cronet. |
| OkHttp 5.x | The rows and the message anchor match 5.x names in the fixture; no 5.x app tested. |
| Android 16 and 17 certificate transparency | The wrap overrides the rejection and the real chain carries real embedded SCTs; not seen on 16/17. |
| `unity_il2cpp`, C# TLS in a real game | Verified with the fixture. One game with such a library is patched and keeps running, but its own C# TLS client was not seen connecting. |
| `unity_il2cpp` on other Unity versions | Verified with Unity 6000.7 (fixture) and 2021.3 (a game). The patch relies on `MethodInfo.methodPointer` being the first field and on libunity invoking `ValidateCertificateNative` through it. The 2021.3 game was patched and kept running; whether it pins through a handler is unknown. The table `UnityWebRequest` verifies through was found on the phone in both; that its requests then accept a proxy missing from the system store was seen with 6000.7 only. If a game refuses, set `trust_proxy_ca` for it. |
| `trust_proxy_ca` on Magisk | Verified on Android 11 with APatch, 13 with KernelSU and 16 with KernelSU-Next, where the CA folder is inside the Conscrypt APEX. |
| `http_engine` on Android 14, 15 and 17 | Verified on Android 16, and on 13, whose updated system module brings Cronet 114. The pin entry is found in the libraries of the Android 14, 15, 16 and 17 images, and the JNI part passes on a desktop Java VM against stand-ins for both class layouts. Check: `http_engine_pins`, on 17 above all, where the system loads the library before the module runs. |
| Encrypted client hello (Android 17) | The import exists on the Android 17 image and not on 16 and earlier. Never run on a phone. |
| Rust through `rustls-platform-verifier` | Its Java check patches correctly in its three published versions. No app using it was run on a phone. A root list compiled into the library (`rust_roots`) and a verifier the app wrote (`rust_pins`) are verified. |
| `go_tls`, `rust_tls` and a linked-in mbedTLS on Android 12 to 15 and 17 | Verified on 11 and 16. They change data in the app's own library and use nothing of the phone's, so no difference is expected. |
| rustls 0.24, and rustls with the aws-lc provider | 0.20 to 0.23 were run with the ring provider. 0.24 is not released; a table that does not fit is left alone. |
| TLS written in Java or Kotlin, libcurl's pin | BouncyCastle and Ktor patch correctly in the fixture and in the published libraries, minified Ktor included. No app or test app using them was run on a phone. |

## Results

The runs named v0.4.0 used a build with the same code, made before the version number was raised.

### Xiaomi Mi 9T, Android 16 (API 36), KernelSU-Next + Zygisk Next 1.5.0, 2026-12-26

A custom ROM. Direct internet from the phone: yes. Proxy: Burp, reached through the relay. Real chains fetched
directly. Test app with OpenSSL 3.5.10 and mbedTLS 3.6.4.

Three runs. v0.3.0: all 28 checks it knows are as expected. The code of v0.4.0, which adds Go, Rust pins and a
linked-in mbedTLS, and on 2026-12-26 the same with the `real_chain` retry fixes: every cell is the same as in
the Redmi K20 table below, except the check that phone skips:

| check | untargeted | targeted | proxy | proxy+real_chain |
|---|---|---|---|---|
| `http_engine_pins` | FAIL | PASS | PASS | PASS |

In the last run the phone's Wi-Fi blocked TLS, so direct connections and the certificate fetches went over USB.

During the second run the public test server with the untrusted root closed every connection, from a PC as
well, so `untrusted_chain`, `static_openssl`, `static_mbedtls` and `webview` failed in the `targeted` column.
Run again against another server of that kind, all four pass; the table counts that run.

Seen separately on this phone:

- **Executable memory**: 377 mappings with a file behind them, all identical to disk; two regions without one
  ([backlog](backlog.md#0-what-a-detector-still-sees-anonymous-executable-memory)).
- **Test app variants**: with OpenSSL 4.1.1, and minified, every check passes with `real_chain`.
- **`HttpEngine` without the Java patches**: passes with `java_dex` off, through the native pin method, and
  fails with `bundled_tls` off as well.
- **`trust_proxy_ca`** adds the CA inside the Conscrypt APEX folder. A Unity game with its hooks off then passes
  the system-trust checks. With the hooks on it passes all seven without the mount.
- **Client certificate export**, the relay, and the removal of the redirect rules when an app is untargeted.
- **WebUI in the KernelSU-Next manager**: the app list with icons, the settings of one app, the help texts,
  saving.
- **A freeze that is not the module's**: the first try on 2026-12-26 stopped because the system froze. It is a
  known deadlock in the KernelSU-Next 3.2.0 for older kernels that this ROM ships: when Android rewrites its
  package list, `track_throne` waits for a worker that waits for the folder Android has locked. Fixed in
  KernelSU-Next by commit `53791c92` (2026-07-20). Only a forced restart helps. The run after it was clean.
- **Update in place** from 0.1.0 to 0.3.0 to the code of 0.4.0, with the old `config.json` accepted as it was.

### Xiaomi M2012K11AG (POCO F3), Android 13 (API 33), KernelSU + BreZygisk 1.0.0, v0.3.0, 2026-12-23

BreZygisk is a fork of ReZygisk. Direct internet from the phone: yes. Proxy: Burp, reached through the
relay. Real chains fetched directly. Test app with OpenSSL 3.5.10.

Every cell is the same as in the Redmi K20 table below, except the check that phone skips. `static_mbedtls`,
`rust_pins` and `go_pins` came later and were not run here.

| check | untargeted | targeted | proxy | proxy+real_chain |
|---|---|---|---|---|
| `http_engine_pins` | FAIL | PASS | PASS | PASS |

The published test app (tag `fixtures-2026-12-23`) sometimes ends `webview` or `webview_certificate` with
"no verdict after 25s": Android's garbage collector took the check's WebView in the middle of the load. The
clean run used a test app with that corrected. The app built with OpenSSL 4.1.1 gave the same table apart
from that bug, and the minified one the same table.

Seen separately on this phone:

- **Cronet pins without the Java patches**: `cronet_pins` and `http_engine_pins` pass with `java_dex` off,
  through the native pin method, and fail with `bundled_tls` off as well.
- **Unity with the proxy's CA hidden from the system store**: same result as on the K20, all seven request
  checks pass with the defaults and no mount.
- **Client certificate export**: the file is written, readable by root only, and its key equals the
  fixture's key.
- **WebUI in the KernelSU manager**: the app list has names, versions and icons, search works, and a proxy
  typed for one app is saved. The log viewer was not opened.
- **Executable code**: 356 executable mappings of the test app identical to disk. The app's memory map has
  no line that names the module, the Zygisk host or `/data/adb`.

### Redmi K20, Android 11 (API 30), APatch + Zygisk Next, v0.4.0, 2026-12-26

Direct internet from the phone: yes, with a VPN app on for the apps. Proxy: Burp, reached through the relay.
Real chains fetched directly. Test app with OpenSSL 3.5.10 and mbedTLS 3.6.4. v0.3.0 gave the same table on
2026-12-23, without the three checks it does not know (`static_mbedtls`, `rust_pins`, `go_pins`).

| check | untargeted | targeted | proxy | proxy+real_chain |
|---|---|---|---|---|
| `custom_trustmanager` | FAIL | PASS | PASS | PASS |
| `nsc_pins` | FAIL | PASS | PASS | PASS |
| `okhttp_pinner` | FAIL | PASS | PASS | PASS |
| `okhttp_real_pins` | PASS | PASS | PASS | PASS |
| `untrusted_chain` | FAIL | PASS | PASS | PASS |
| `post_handshake_digest` | FAIL | PASS | FAIL | PASS |
| `static_openssl` | FAIL | PASS | PASS | PASS |
| `static_openssl_pins` | FAIL | PASS | FAIL | PASS |
| `dynamic_openssl` | FAIL | PASS | FAIL | PASS |
| `static_mbedtls` | FAIL | PASS | PASS | PASS |
| `bundled_conscrypt` | FAIL | PASS | PASS | PASS |
| `bundled_conscrypt_pins` | FAIL | PASS | FAIL | PASS |
| `rust_roots` | PASS | PASS | FAIL | PASS |
| `rust_pins` | PASS | PASS | FAIL | PASS |
| `go_pins` | PASS | PASS | FAIL | PASS |
| `cronet_pins` | FAIL | PASS | PASS | PASS |
| `http_engine_pins` | SKIP | SKIP | SKIP | SKIP |
| `client_cert` | PASS | PASS | PASS | PASS |
| `client_cert_keystore` | PASS | PASS | PASS | PASS |
| `webview` | FAIL | PASS | PASS | PASS |
| `webview_certificate` | PASS | PASS | FAIL | PASS |
| `dart_post_handshake` | PASS | PASS | FAIL | PASS |
| `dart_bad_cert_callback` | PASS | PASS | PASS | PASS |
| `unity_system_trust` | PASS | PASS | PASS | PASS |
| `unity_cert_handler` | FAIL | PASS | PASS | PASS |
| `unity_ca_mounted` | FAIL | FAIL | PASS | FAIL |
| `dotnet_system_trust` | PASS | PASS | PASS | PASS |
| `dotnet_callback` | FAIL | PASS | PASS | PASS |
| `dotnet_sslstream` | FAIL | PASS | PASS | PASS |
| `dotnet_servicepoint` | FAIL | PASS | PASS | PASS |
| `csharp_tls_bouncycastle` | FAIL | PASS | PASS | PASS |

Every cell that ran matches the expectation. In `proxy`, where `real_chain` is off, the FAILs that
`proxy+real_chain` turns into PASS are checks that look at the certificate themselves: pins written by
hand, `webview_certificate`, and `rust_roots`, which needs the proxy's CA that `real_chain` fetches.

The development build just before the release gave the same table with OpenSSL 4.1.1 in the test app and
with the minified test app (`MINIFY=1`). The only difference to v0.3.0 was `unity_ca_mounted`, because
Unity still got the mount by itself.

Seen separately on this phone:

- **Unity with the proxy's CA hidden from the system store** (v0.3.0): with the defaults all seven request
  checks pass and there is no mount. With `foreign_runtime` off all seven fail. With `foreign_runtime` off
  and `trust_proxy_ca` on, the two system-trust checks pass and the five pin checks fail.
- **Cronet pins without the Java patches** (development build): `cronet_pins` passes with `java_dex` off,
  through the native pin method, and fails with `bundled_tls` off as well.
- **Not targeted, through the proxy**: `cronet_pins` fails with `ERR_SSL_PINNED_KEY_NOT_IN_CERT_CHAIN` and the
  trust checks fail. With DEX patching off, `okhttp_real_pins` passes on the real chain alone.
- **Executable code** (v0.3.0): 283 executable mappings of the test app identical to disk.

Verified by hand on 2026-12-22: a request to a `redirect_ports` port reaches the proxy; the exported client
key equals the fixture's key; the WebUI shows, loads and saves every per-app field.
