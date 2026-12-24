# tests/test-app

The one APK that exercises the four things that distinguish this architecture (plan §1.14):

| check | surface | expected at `max` |
|---|---|---|
| `custom_trustmanager` | `platform_tls` (conscrypt wrap) | PASS, and the app's `X509TrustManager` must report it was invoked |
| `nsc_pins` | `platform_tls` | PASS |
| `okhttp_pinner` | `okhttp_pinner` (DEX patch) | PASS |
| `okhttp_real_pins` | OkHttp `CertificatePinner` with the server's real pins (`testPins`) against `testHostPlain`, a host outside the bogus NSC pin-set: the React Native / Retrofit case | PASS; with `surfaces.java_dex: false` it passes only with `real_chain: true` |
| `untrusted_chain` | `platform_tls` (an `untrusted-root.testserver.host` chain, the no-proxy stand-in for interception) | PASS |
| `post_handshake_digest` | app code that reads the session's chain and compares public-key hashes with `testPins` (`gradle.properties`) | FAIL at `max`; PASS with `real_chain: true` for the package (`peer_chain`) |
| `webview` | `chromium` (WebView loads `untrusted-root.testserver.host`) | PASS once the Chromium verifier patch is in; FAIL with SSL error 3 otherwise |
| `webview_certificate` | app code that reads `WebView.getCertificate()` for `testHostPlain` and wants it signed by a key of `testPins` | FAIL at `max` behind a proxy (the proxy's certificate); PASS with `real_chain: true` (`peer_chain`), and with no proxy |
| `static_openssl` | `static_openssl` (a bundled OpenSSL 3.x, `libtestossl.so`, handshakes with `untrusted-root.testserver.host` under `SSL_VERIFY_PEER`, once through `TLS_client_method` and once through `TLS_method`; it connects directly, so Burp's system CA cannot make it pass) | PASS with `verify_result=0` twice; FAIL with `verify_result=19` untargeted; SKIP when the APK was built without `OPENSSL_DIR` |
| `static_openssl_pins` | the comparison of `dynamic_openssl` compiled into `libtestossl.so`, where OpenSSL is linked in and no call goes through an import | FAIL at `max` (the proxy's keys); PASS with `real_chain: true`; SKIP when the APK was built without `OPENSSL_DIR` |
| `dynamic_openssl` | native pinning by hand over a *shared* OpenSSL the app bundles (`libtestdyn.so` → `libssl.so`): reads the peer chain from libssl after the handshake and compares key hashes with `testPins`, as libcurl's pinned public key does | FAIL at `max` (the proxy's keys); PASS with `real_chain: true`; SKIP when `OPENSSL_DIR` has no shared build |
| `static_mbedtls` | the handshake of `static_openssl` over an mbedTLS linked into the app's library with its functions hidden | PASS; FAIL untargeted; SKIP when the APK was built without `MBEDTLS_DIR` |
| `bundled_conscrypt` | a Conscrypt the app bundles (`org.conscrypt:conscrypt-android`) under a `TrustManager` that refuses every chain | PASS (DEX patch); FAIL untargeted, proxy or not |
| `bundled_conscrypt_pins` | the same, plus a comparison of the session's chain with `testPins` after the handshake | FAIL at `max` behind a proxy; PASS with `real_chain: true`, and with no proxy; FAIL untargeted |
| `rust_roots` | three rustls clients (`libtestrust.so` over `tests/rust_roots`) that trust only the public roots compiled into the library, in the three forms the crates ship them | PASS with no proxy; FAIL behind one without `real_chain`; PASS with `real_chain: true`, which is when the module knows the proxy's CA; SKIP when the APK was built without cargo |
| `rust_pins` | a rustls client with a `ServerCertVerifier` of its own that compares the server's keys with `testPins` | PASS with no proxy; FAIL behind one without `real_chain`; PASS with `real_chain: true` (`rust_tls`); SKIP when the APK was built without cargo |
| `go_pins` | a client on Go's `crypto/tls` that checks the server against the phone's CA files, which Go reads itself, and its keys against `testPins` | as `rust_pins` (`go_tls`); SKIP when the APK was built without Go |
| `cronet_pins` | embedded Cronet with pins that match nothing and `enablePublicKeyPinningBypassForLocalTrustAnchors(false)`, so native code enforces them | PASS (`cronet_pins`, and `chromium` when a proxy is in the path); FAIL untargeted with `ERR_SSL_PINNED_KEY_NOT_IN_CERT_CHAIN`, proxy or not |
| `http_engine_pins` | the same request through Android's own Cronet, `android.net.http.HttpEngine` | PASS (`http_engine`, both lines); FAIL untargeted like `cronet_pins`; SKIP where Android has no `HttpEngine` (before 14, except a 13 whose system modules are up to date) |
| `client_cert` | mutual TLS with a software key: presents the bundled `res/raw/client.p12` to a local server that demands a client certificate (`mtls/serve.sh start` puts it on the phone) | PASS with or without the module; with `export_client_cert: true` the key and certificate appear under `/data/adb/pinning_haters/client_certs/dev.pinninghaters.testapp/` and must equal `mtls/client.key`; SKIP when the server is not running |
| `client_cert_keystore` | the same handshake with a key generated inside the Android Keystore | PASS with or without the module; no file is ever written, and the module log says the key cannot be exported |
| `exec_bytes` (second button) | release check, plan §1.16 item 6 | PASS: every file-backed executable mapping is byte-identical to disk (read through `/proc/self/mem`, no native code). The line also counts the executable regions with no file behind them, which do not decide the verdict |

A test app where everything passes teaches nothing about the tier boundaries.

## Build

Needs the Android SDK and a JDK 17. `testHost` in `gradle.properties` (default `example.com`) feeds
the OkHttp pinner and the UI; the Network Security Config cannot read Gradle properties, so change
the `<domain>` in `app/src/main/res/xml/network_security_config.xml` too. Put your interception
proxy in front of that host.

```
cd tests/test-app && gradle assembleDebug          # or ./gradlew after `gradle wrapper`
adb install -r app/build/outputs/apk/debug/app-debug.apk
```

`tools/fetch_testapp_deps.sh <dir> --openssl 3.4.1 --mbedtls 3.6.4` downloads the runtime jars and the
Cronet AARs from Maven Central and builds OpenSSL (`shared`) and mbedTLS with the NDK (about a minute); CI does
exactly that and publishes the APK as the `pinning-haters-test-app` artifact.

Without Gradle, `build_manual.sh` does the same with `aapt2` + `javac` + `d8` + `apksigner`:
`BUILD_TOOLS`, `ANDROID_JAR` and `JARS_DIR` (what `fetch_testapp_deps.sh` puts there: OkHttp, Okio,
the Kotlin stdlib, Conscrypt, the Cronet jars and `aar-jni`) are required; `ANDROID_NDK_HOME` adds the
native helpers, and `OPENSSL_DIR` (an OpenSSL 3.x tree configured with `./Configure
android-arm64 shared` and built with `make build_libs`) adds `libtestossl.so` (`static_openssl`)
and the shared `libssl.so`/`libcrypto.so` for `dynamic_openssl`. Without the shared libraries
`dynamic_openssl` reports SKIP. With the NDK and cargo's Android target (`rustup target add
aarch64-linux-android`) the Rust clients are built too; else `rust_roots` and `rust_pins` report SKIP.
With the NDK and Go, `go_pins` is built; with `MBEDTLS_DIR`, `static_mbedtls`. The mutual-TLS server (`mtls/serve.sh`) also needs
`make apps/openssl` in that tree.

`MINIFY=1 ./build_manual.sh` runs R8 over the libraries (`minify.pro`), so OkHttp's classes lose
their names as in a release build; `okhttp_pinner` must still PASS, through the string anchor.

Target `dev.pinninghaters.testapp` in `/data/adb/pinning_haters/config.json`, enable logging, run
the checks, then compare the on-screen verdicts (also in `adb logcat -s pinning-haters-test`) with
the coverage lines in the log file.

CI (`contract.yml`, job `build-test-app`) builds it on every push. Running it still needs a rooted
device; its `libtestossl.so` also feeds the host tests as the OpenSSL 3.2+ fixture.
