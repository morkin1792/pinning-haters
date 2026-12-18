# tests/flutter-app

A Flutter app whose pinning is written in Dart, the part no hook reaches. Both checks run on
dart:io's BoringSSL inside `libflutter.so`.

| check | what the app does | expected through a proxy |
|---|---|---|
| `dart_post_handshake` | default trust, then compares the SHA-1 of `response.certificate` with the real leaf's (Dio's `validateCertificate` recipe) | FAIL at `max`; PASS with `real_chain: true` |
| `dart_bad_cert_callback` | `SecurityContext(withTrustedRoots: false)` and a fingerprint decision in `badCertificateCallback` | PASS either way (the `flutter` swap); with `real_chain` the callback sees the pinned leaf |

Build with `flutter` on `PATH` and the Android SDK: `tests/flutter-app/build.sh`. The script reads
the real leaf of `TEST_HOST` (default `example.com`) at build time, so run it off any proxy and
rebuild when the site renews its certificate. Only `lib/` and `pubspec.yaml` are kept in git; the
Android scaffolding is generated. Target `dev.pinninghaters.flutterapp`, launch it, and read the
`PH_FLUTTER` lines in logcat (or the screen; tap to run again).
