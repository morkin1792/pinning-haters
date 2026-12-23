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
   - `tests/test-app/build_manual.sh` (see its README; `OPENSSL_DIR` adds the two native checks).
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
wins, and `SHA256SUMS` is rewritten. Fixtures releases are never marked as the latest
release, so the module's own releases stay the default download. The APK files are never committed.

## What the checks stand for

| check | the kind of app it represents |
|---|---|
| `custom_trustmanager`, `nsc_pins`, `untrusted_chain` | Java/Kotlin on Android's TLS: custom trust code, Network Security Config pins, a chain the phone does not trust |
| `okhttp_pinner`, `okhttp_real_pins` | OkHttp's pinner (Retrofit, React Native); the second with the server's real pins |
| `post_handshake_digest` | pinning written by hand in Java after the connection is up |
| `static_openssl`, `static_openssl_pins`, `dynamic_openssl` | native code over OpenSSL: built into the app's library, without and with keys pinned by hand, or shipped as shared libraries and pinned by hand |
| `bundled_conscrypt`, `bundled_conscrypt_pins` | Java/Kotlin over a Conscrypt the app brings itself, without and with keys pinned by hand |
| `rust_roots` | Rust (rustls) that trusts only the public root list compiled into its library |
| `cronet_pins` | embedded Cronet with its own pins enforced |
| `http_engine_pins` | the same through Android's own Cronet, `HttpEngine`; SKIP where Android has none (before 14) |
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
| `real_chain` on Android 12 to 16 | The import it hooks exists on the API 31, 33, 34, 35 and 36 reference images (`tools/check_elf_contracts.sh`). Behaviour unverified. |
| `real_chain`, the redirect and the client-certificate export on KernelSU and Magisk | The companion writes into the app's memory and runs `iptables`; whether those root managers' SELinux domains allow both is unverified. |
| Static BoringSSL real chain on other engines | Verified on Flutter 3.50.3 and one older engine. The session layout is discovered at run time and refused when it does not match. |
| Cronet from Google Play Services | Both patches fit the files of version 160 on the host: its Java verifier and the native pin method. Never run on a phone; the test phone's Play Services did not have the module. |
| The relay on Android 17 | Android 17 asks for a [permission before an app reaches the local network](https://developer.android.com/privacy-and-security/local-network-permission). The redirected app dials the real server and the firewall sends it to a loopback address, so the check should not see a local one, but nobody has run it. `"relay": false` is the way round. |
| The relay on KernelSU and Magisk | The companion must be allowed to listen on a loopback address and to connect out in that root manager's SELinux domain. When it cannot listen, the launch log says `(no relay)` and the traffic goes straight to the proxy as before. |
| A relocated OkHttp with a certificate transparency interceptor | The interceptor patch needs OkHttp's own `Interceptor.Chain` name; with a relocated one it reports `no_callee`. The other half of that surface does not depend on it. |
| OkHttp 2 rows | Patch correctly in the fixture; no real app with them was at hand. |
| .NET (MAUI, Xamarin) | No fixture, never run on a phone. .NET 6 and later go through Android's TLS; the pieces are covered, and code built on `SslStream` depends on `real_chain`. Old Xamarin.Android with its own TLS is covered by `xamarin_mono`, tested on the host with stand-in libraries. |
| Client certificate through a proxy that requests one | Only the direct capture was exercised. |
| Hiding the host's library on KernelSU, Magisk and Zygisk Next 1.5+ | Verified with Zygisk Next 1.4.5 on APatch only. Magisk maps modules from a memfd, not from `/data/adb`; whether its own library shows a path there is unverified. |
| Embedded Cronet 143 and later | The fixture uses Cronet 119. The Java verifier of Cronet 143, of WebView and Chrome 159, and of a minified app with Cronet 143 patches correctly on the host. Never run on a phone. Build the fixture with a current Cronet. |
| OkHttp 5.x | The rows and the message anchor match 5.x names in the fixture; no 5.x app tested. |
| Android 16 and 17 certificate transparency | The wrap overrides the rejection and the real chain carries real embedded SCTs; not seen on 16/17. |
| `unity_il2cpp`, C# TLS in a real game | Verified with the fixture. One game with such a library is patched and keeps running, but its own C# TLS client was not seen connecting. |
| `unity_il2cpp` on other Unity versions | Verified with Unity 6000.7 (fixture) and 2021.3 (a game). The patch relies on `MethodInfo.methodPointer` being the first field and on libunity invoking `ValidateCertificateNative` through it. The 2021.3 game was patched and kept running; whether it pins through a handler is unknown. The table `UnityWebRequest` verifies through was found on the phone in both; that its requests then accept a proxy missing from the system store was seen with 6000.7 only. If a game refuses, set `trust_proxy_ca` for it. |
| `trust_proxy_ca` on Android 14+ (CA folder inside the Conscrypt APEX) and on KernelSU/Magisk | Verified on Android 11, APatch: the APEX folder does not exist there, and the mount and relabel ran in APatch's root domain. |
| `http_engine` (Android 14+) | The pin entry is found in the libraries of the Android 14, 15, 16 and 17 images, and the JNI part passes on a desktop Java VM against stand-ins for both class layouts. Never run on a phone. Check: `http_engine_pins`, on 17 above all, where the system loads the library before the module runs. |
| Encrypted client hello (Android 17) | The import exists on the Android 17 image and not on 16 and earlier. Never run on a phone. |
| Rust through `rustls-platform-verifier` | Its Java check patches correctly in its three published versions. No app using it was run on a phone. A root list compiled into the library is verified (`rust_roots`). |
| TLS written in Java or Kotlin, libcurl's pin | BouncyCastle and Ktor patch correctly in the fixture and in the published libraries, minified Ktor included. No app or test app using them was run on a phone. |

## Results

### Redmi K20, Android 11 (API 30), APatch + Zygisk Next, v0.3.0, 2026-12-23

Direct internet from the phone: yes. Proxy: Burp, reached through the relay. Real chains fetched directly.
Test app with OpenSSL 3.5.10.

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
| `bundled_conscrypt` | FAIL | PASS | PASS | PASS |
| `bundled_conscrypt_pins` | FAIL | PASS | FAIL | PASS |
| `rust_roots` | PASS | PASS | FAIL | PASS |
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
