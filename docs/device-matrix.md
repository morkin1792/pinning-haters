# Device matrix: checking a phone the module has not seen

`tools/device_matrix.py` runs the fixture apps through every configuration and compares each verdict
with what that configuration should produce. A cell that differs is the finding; nothing else has to
be known about the module. Run it on every new phone, Android version or root manager, and paste the
table below.

## Procedure

1. Install the module zip, reboot, and enable adb. The phone needs working internet of its own, and
   an interception proxy it can reach that accepts direct TLS (Burp: "Support invisible proxying").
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
| `static_openssl`, `dynamic_openssl` | native code over OpenSSL: built into the app's library, or shipped as shared libraries and pinned by hand |
| `cronet_pins` | embedded Cronet with its own pins enforced |
| `webview` | a WebView page behind a chain the phone does not trust |
| `client_cert`, `client_cert_keystore` | mutual TLS with a software key and with a keystore key |
| `dart_post_handshake`, `dart_bad_cert_callback` | Flutter: pinning written in Dart, both recipes |
| `unity_system_trust`, `unity_cert_handler` | Unity's `UnityWebRequest`: trust from the system CA folder, and a C# `CertificateHandler` pin |
| `dotnet_system_trust`, `dotnet_callback`, `dotnet_sslstream`, `dotnet_servicepoint` | .NET's own networking in a Unity game, with each kind of validation callback |
| `csharp_tls_bouncycastle` | TLS written in C# (some Unity HTTP plugins): a known gap, expected to fail |

## Pending checks

Implemented, not yet seen working on a device of that kind. Each line is something the matrix (or the
named app) settles.

| What | Status |
|---|---|
| `real_chain` on Android 12 to 16 | The import it hooks exists on the API 31, 33, 34, 35 and 36 reference images (`tools/check_elf_contracts.sh`). Behaviour unverified. |
| `real_chain`, the redirect and the client-certificate export on KernelSU and Magisk | The companion writes into the app's memory and runs `iptables`; whether those root managers' SELinux domains allow both is unverified. |
| Static BoringSSL real chain on other engines | Verified on Flutter 3.50.3 and one older engine. The session layout is discovered at run time and refused when it does not match. |
| Cronet from Google Play Services | The patches name Cronet's own classes; whether Play Services' copy keeps those names is unverified (the module was not present on the test phone). |
| OkHttp 2 rows | Patch correctly in the fixture; no real app with them was at hand. |
| .NET (MAUI, Xamarin) | Expected to work through Android's TLS; no fixture. |
| Client certificate through a proxy that requests one | Only the direct capture was exercised. |
| Hiding the host's library on KernelSU, Magisk and Zygisk Next 1.5+ | Verified with Zygisk Next 1.4.5 on APatch only. Magisk maps modules from a memfd, not from `/data/adb`; whether its own library shows a path there is unverified. |
| Embedded Cronet 143 and later | The fixture uses Cronet 119. A reviewer reports Chromium switching to its own root store and verifier; WebView 157 on the K20 still goes through the patched Java verifier. Build the fixture with a current Cronet. |
| OkHttp 5.x | The rows and the message anchor match 5.x names in the fixture; no 5.x app tested. |
| Android 16 and 17 certificate transparency | The wrap overrides the rejection and the real chain carries real embedded SCTs; not seen on 16/17. |
| `unity_il2cpp` .NET part (`dotnet_system_trust`, `dotnet_callback`, `dotnet_sslstream`, `dotnet_servicepoint`) | Built and host-tested, not run on a device yet (the phone was away). Fixture v2 (`unityapp-v2.apk`) carries all seven Unity checks, including `csharp_tls_bouncycastle`, the known gap, expected to fail. The table address decoder matches the libil2cpp of Unity 6000.7 (two builds) and 2021.3 (a game); the table layout matches Unity 6000.7's generated marshaling struct. To settle: both fixture rows pass with the surface on, `dotnet_callback` fails with it off. Also open: whether libunity's own `UnityWebRequest` registers through the same table (then `unity_system_trust` passes with the CA hidden and `trust_proxy_ca` off, and Unity games would not need the mount). |
| `unity_il2cpp` on other Unity versions | Verified with Unity 6000.7 (fixture) and 2021.3 (a game). The patch relies on `MethodInfo.methodPointer` being the first field and on libunity invoking `ValidateCertificateNative` through it. The 2021.3 game was patched and kept running; whether it pins through a handler is unknown. |
| `trust_proxy_ca` on Android 14+ (CA folder inside the Conscrypt APEX) and on KernelSU/Magisk | Verified on Android 11, APatch: the APEX folder does not exist there, and the mount and relabel ran in APatch's root domain. |
| `android.net.http.HttpEngine` (Android 14+) | Not covered by any patch: its verifier is part of the system. Needs a design, not a test. |

## Results

## Redmi K20, Android 11 (API 30), APatch + Zygisk Next, 2026-12-18

Direct internet from the phone: **no** (the Wi-Fi it was on passed ping but no TCP data that day).
Proxy: Burp, invisible listener. Real chains fetched through a plain HTTP proxy (`--fetch-proxy`).

| check | untargeted | targeted | proxy | proxy+real_chain |
|---|---|---|---|---|
| `custom_trustmanager` | pending | pending | PASS | PASS |
| `nsc_pins` | pending | pending | PASS | PASS |
| `okhttp_pinner` | pending | pending | PASS | PASS |
| `okhttp_real_pins` | pending | pending | PASS | PASS |
| `untrusted_chain` | pending | pending | PASS | PASS |
| `post_handshake_digest` | pending | pending | FAIL | PASS |
| `static_openssl` | pending | pending | PASS | PASS |
| `dynamic_openssl` | pending | pending | FAIL | PASS |
| `cronet_pins` | pending | pending | PASS | PASS |
| `client_cert` | pending | pending | PASS | PASS |
| `client_cert_keystore` | pending | pending | PASS | PASS |
| `webview` | pending | pending | PASS | PASS |
| `dart_post_handshake` | pending | pending | FAIL | PASS |
| `dart_bad_cert_callback` | pending | pending | PASS | PASS |

Every cell that ran matches the expectation: the three FAILs in `proxy` are the hand-written pin
checks seeing the proxy's certificates, which is what `real_chain` then fixes. `untargeted` and
`targeted` need the phone to reach the internet itself and are owed. Seen separately on this phone:
untargeted through the proxy, `cronet_pins` FAILs with `ERR_SSL_PINNED_KEY_NOT_IN_CERT_CHAIN` and the
trust checks FAIL; with DEX patching off, `okhttp_real_pins` passes on the real chain alone.

Also verified here by hand: the minified build of the test app (`MINIFY=1`) passes `okhttp_pinner`
through the string anchor; a request to a `redirect_ports` port reaches the proxy; the exported
client key equals the fixture's key; the WebUI shows, loads and saves every per-app field.
