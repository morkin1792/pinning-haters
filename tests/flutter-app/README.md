# tests/flutter-app

A Flutter app whose pinning is written in Dart, the part no hook reaches. Both checks run on
dart:io's BoringSSL inside `libflutter.so`.

| check | what the app does | expected through a proxy |
|---|---|---|
| `dart_post_handshake` | default trust, then compares the SHA-1 of `response.certificate` with the real leaf's (Dio's `validateCertificate` recipe) | FAIL at `max`; PASS with `real_chain: true` |
| `dart_bad_cert_callback` | `SecurityContext(withTrustedRoots: false)` and a fingerprint decision in `badCertificateCallback` | PASS either way (the `flutter` swap); with `real_chain` the callback sees the pinned leaf |

Build with `flutter` on `PATH` and the Android SDK: `tests/flutter-app/build.sh`. The script reads
the real leaf of `TEST_HOST` (default `example.com`) at build time, off any proxy. A built APK does
not go stale when the site renews its certificate: a pin saved on the phone wins over the compiled
one. The app's "Learn the pin" button saves the leaf it sees (meaningful only while the app is not
intercepted), and `tools/device_matrix.py` writes the same file as root
(`/data/user/0/dev.pinninghaters.flutterapp/code_cache/ph_pin_<host>.txt`) with the leaf it reads
from the workstation. Only `lib/` and `pubspec.yaml` are kept in git; the
Android scaffolding is generated. Target `dev.pinninghaters.flutterapp`, launch it, and read the
`PH_FLUTTER` lines in logcat (or the screen; tap to run again).
