# Device matrix: checking a phone the module has not seen

`tools/device_matrix.py` runs the fixture apps through every configuration and compares each verdict
with what that configuration should produce. A cell that differs is the finding; nothing else has to
be known about the module. Run it on every new phone, Android version or root manager, and paste the
table below.

## Procedure

1. Install the module zip, reboot, and enable adb. The phone needs working internet of its own, and
   an interception proxy it can reach that accepts direct TLS (Burp: "Support invisible proxying").
2. Build or fetch the fixtures:
   - `tests/test-app/build_manual.sh` (see its README; `OPENSSL_DIR` adds the two native checks).
   - `tests/flutter-app/build.sh` (needs the Flutter SDK; a built APK keeps working until the test
     host renews its certificate).
3. Optional, for the two mutual-TLS checks: `OPENSSL_DIR=... tests/test-app/mtls/serve.sh start`.
4. Run:

   ```sh
   PH_DEVICE=<serial> tools/device_matrix.py --proxy <proxy-ip:port> \
       --testapp tests/test-app/build-manual/app-debug.apk --flutterapp <flutter apk> --out docs/device-matrix.md
   ```

The phone's `config.json` is put back at the end. Scenarios that cannot run (no proxy, no internet on
the phone) are printed as `pending`, never as failures.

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

## Pending checks

Implemented, not yet seen working on a device of that kind. Each line is something the matrix (or the
named app) settles.

| What | Status |
|---|---|
| `real_chain` on Android 12 to 16 | The import it hooks exists on the API 31, 33, 34, 35 and 36 reference images (`tools/check_elf_contracts.sh`). Behaviour unverified. |
| `real_chain`, the redirect and the client-certificate export on KernelSU and Magisk | The companion writes into the app's memory and runs `iptables`; whether those root managers' SELinux domains allow both is unverified. |
| Static BoringSSL real chain on other engines | Verified on Flutter 3.50.3 and one older engine. The session layout is discovered at run time and refused when it does not match. |
| Cronet from Google Play Services | The patches name Cronet's own classes; whether Play Services' copy keeps those names is unverified (the module was not present on the test phone). |
| OkHttp 2 and IBM MobileFirst rows | Patch correctly in the fixture; no real app with them was at hand. |
| .NET (MAUI, Xamarin) | Expected to work through Android's TLS; no fixture. |
| Client certificate through a proxy that requests one | Only the direct capture was exercised. |
| `android.net.http.HttpEngine` (Android 14+) | Not covered by any patch: its verifier is part of the system. Needs a design, not a test. |

## Results

## Redmi K20, Android 11 (API 30), APatch + Zygisk Next, 2026-12-18

Direct internet from the phone: **no** (the Wi-Fi it was on passed ping but no TCP data that day).
Proxy: Burp, invisible listener, reachable.

| check | untargeted | targeted | proxy | proxy+real_chain |
|---|---|---|---|---|
| `custom_trustmanager` | pending | pending | PASS | pending |
| `nsc_pins` | pending | pending | PASS | pending |
| `okhttp_pinner` | pending | pending | PASS | pending |
| `okhttp_real_pins` | pending | pending | PASS | pending |
| `untrusted_chain` | pending | pending | PASS | pending |
| `post_handshake_digest` | pending | pending | FAIL | pending |
| `static_openssl` | pending | pending | PASS | pending |
| `dynamic_openssl` | pending | pending | FAIL | pending |
| `cronet_pins` | pending | pending | PASS | pending |
| `client_cert` | pending | pending | PASS | pending |
| `client_cert_keystore` | pending | pending | PASS | pending |
| `webview` | pending | pending | PASS | pending |
| `dart_post_handshake` | pending | pending | FAIL | pending |
| `dart_bad_cert_callback` | pending | pending | PASS | pending |

Every cell that ran matches the expectation. The three pending columns need the phone to reach the
internet itself. Their decisive cells were each seen on this phone on 2026-12-17, one at a time,
while its network worked: with `real_chain` on, `post_handshake_digest`, `okhttp_real_pins` (DEX
patching off), `dynamic_openssl`, `dart_post_handshake` and `dart_bad_cert_callback` PASS; untargeted
through the proxy, `cronet_pins` FAILs with `ERR_SSL_PINNED_KEY_NOT_IN_CERT_CHAIN` and the trust
checks FAIL. The full matrix in one run is still owed.

Also verified here by hand: the minified build of the test app (`MINIFY=1`) passes `okhttp_pinner`
through the string anchor; a request to a `redirect_ports` port reaches the proxy; the exported
client key equals the fixture's key; the WebUI shows, loads and saves every per-app field.
