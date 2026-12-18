#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-3.0-or-later
# Builds the Flutter test app (release, arm64). Needs flutter on PATH, the Android SDK and openssl.
# The Android scaffolding is generated here and not kept in git; only lib/ and pubspec.yaml are ours.
#   TEST_HOST=example.com tests/flutter-app/build.sh
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
cd "$here"
host=${TEST_HOST:-example.com}
# The pin is the real server's leaf as seen from the build machine: build it off any proxy.
pin=$(openssl s_client -connect "$host:443" -servername "$host" </dev/null 2>/dev/null |
      openssl x509 -outform der | openssl dgst -sha1 -r | cut -d' ' -f1)
[ ${#pin} -eq 40 ] || { echo "could not read $host's certificate" >&2; exit 1; }

[ -d android ] || flutter create --platforms android --org dev.pinninghaters --project-name flutterapp . >/dev/null
manifest=android/app/src/main/AndroidManifest.xml
grep -q android.permission.INTERNET "$manifest" ||
    sed -i 's#<application#<uses-permission android:name="android.permission.INTERNET"/>\n    <application#' "$manifest"

flutter build apk --release --target-platform android-arm64 --dart-define=TEST_HOST="$host" --dart-define=TEST_PIN_SHA1="$pin"
ls -l "$here/build/app/outputs/flutter-apk/app-release.apk"
echo "pin (sha1 of $host's leaf): $pin"
