// SPDX-License-Identifier: GPL-3.0-or-later
// pinning-haters test app: certificate pinning written in Dart, the two ways Flutter apps do it.
// Both run on dart:io's BoringSSL inside libflutter.so; no Java, no plugin.
import 'dart:io';
import 'dart:ui' show PlatformDispatcher;

import 'package:flutter/widgets.dart';

const host = String.fromEnvironment('TEST_HOST', defaultValue: 'example.com');
// SHA-1 of the real server's leaf certificate (DER), lower-case hex. Servers renew their
// certificates every few weeks, so the value compiled in by build.sh is only the last resort:
//   1. a launch route `/pin/<sha1>` (adb: `am start -n ... --es route /pin/<sha1>`), which is how
//      tools/device_matrix.py passes the value it reads from the workstation;
//   2. the value "Learn the pin" saved earlier on this phone;
//   3. the compiled one.
const compiledPin = String.fromEnvironment('TEST_PIN_SHA1');
String pin = compiledPin;
String pinSource = 'compiled in';

File get _pinFile => File('${Directory.systemTemp.path}/ph_pin_$host.txt');

void loadPin() {
  final route = PlatformDispatcher.instance.defaultRouteName;
  final fromRoute = RegExp(r'^/pin/([0-9a-f]{40})$').firstMatch(route);
  if (fromRoute != null) {
    pin = fromRoute.group(1)!;
    pinSource = 'from the launch route';
    return;
  }
  try {
    final saved = _pinFile.readAsStringSync().trim();
    if (RegExp(r'^[0-9a-f]{40}$').hasMatch(saved)) {
      pin = saved;
      pinSource = 'learned on this phone';
    }
  } catch (_) {
    // nothing learned yet
  }
}

/// Reads the server's current leaf and keeps it as the pin. Only meaningful while this app is NOT
/// being intercepted (not targeted, or no redirect): otherwise it would learn the proxy's leaf, or,
/// with `real_chain`, prove nothing.
Future<String> learnPin() async {
  final client = HttpClient();
  try {
    final response = await (await client.getUrl(Uri.parse('https://$host/'))).close();
    await response.drain<void>();
    final cert = response.certificate;
    if (cert == null) return 'learn FAIL: no certificate on the response';
    pin = hex(cert.sha1);
    pinSource = 'learned on this phone';
    _pinFile.writeAsStringSync(pin);
    return 'learned $pin (issuer ${cert.issuer})';
  } catch (e) {
    return 'learn FAIL: $e';
  } finally {
    client.close(force: true);
  }
}

String hex(List<int> bytes) => bytes.map((b) => b.toRadixString(16).padLeft(2, '0')).join();

/// The dio `validateCertificate` recipe: let the handshake finish with default trust, then compare
/// the fingerprint of the certificate the response reports. Nothing to hook; it passes only if the
/// certificate Dart sees is the real server's (`real_chain`).
Future<String> postHandshakeFingerprint() async {
  final client = HttpClient();
  try {
    final response = await (await client.getUrl(Uri.parse('https://$host/'))).close();
    await response.drain<void>();
    final cert = response.certificate;
    if (cert == null) return 'dart_post_handshake FAIL: no certificate on the response';
    return hex(cert.sha1) == pin
        ? 'dart_post_handshake PASS: HTTP ${response.statusCode}, leaf matches the pin (issuer ${cert.issuer})'
        : 'dart_post_handshake FAIL: leaf does not match the pin (issuer ${cert.issuer})';
  } catch (e) {
    return 'dart_post_handshake FAIL: $e';
  } finally {
    client.close(force: true);
  }
}

/// The other recipe: trust no root at all, so every chain is "bad", and decide in
/// badCertificateCallback by fingerprint. Passes when the request completes; the line also says
/// what the callback itself saw.
Future<String> badCertificateCallbackPin() async {
  final client = HttpClient(context: SecurityContext(withTrustedRoots: false));
  String saw = 'never called';
  client.badCertificateCallback = (cert, h, port) {
    final ok = hex(cert.sha1) == pin;
    if (saw == 'never called' || ok) saw = ok ? 'the pinned leaf' : 'issuer ${cert.issuer}';
    return ok;
  };
  try {
    final response = await (await client.getUrl(Uri.parse('https://$host/'))).close();
    await response.drain<void>();
    return 'dart_bad_cert_callback PASS: HTTP ${response.statusCode} (callback saw $saw)';
  } catch (e) {
    return 'dart_bad_cert_callback FAIL: $e (callback saw $saw)';
  } finally {
    client.close(force: true);
  }
}

void main() {
  WidgetsFlutterBinding.ensureInitialized();
  loadPin();
  runApp(const App());
}

class App extends StatefulWidget {
  const App({super.key});
  @override
  State<App> createState() => _AppState();
}

class _AppState extends State<App> {
  String out = 'running...';

  @override
  void initState() {
    super.initState();
    run();
  }

  Future<void> run() async {
    final lines = <String>['target https://$host/\npin $pin ($pinSource)'];
    for (final check in [postHandshakeFingerprint, badCertificateCallbackPin]) {
      final line = await check();
      // ignore: avoid_print
      print('PH_FLUTTER $line');
      lines.add(line);
      setState(() => out = lines.join('\n\n'));
    }
  }

  Widget _button(String label, VoidCallback onTap) => GestureDetector(
        onTap: onTap,
        child: Container(
          padding: const EdgeInsets.symmetric(horizontal: 14, vertical: 10),
          color: const Color(0xFF2B62D9),
          child: Text(label, style: const TextStyle(color: Color(0xFFFFFFFF), fontSize: 14)),
        ),
      );

  @override
  Widget build(BuildContext context) => Directionality(
        textDirection: TextDirection.ltr,
        child: ColoredBox(
          color: const Color(0xFFFFFFFF),
          child: SafeArea(
            child: Padding(
              padding: const EdgeInsets.all(16),
              child: Column(
                crossAxisAlignment: CrossAxisAlignment.start,
                children: [
                  Row(children: [
                    _button('Run checks', run),
                    const SizedBox(width: 12),
                    _button('Learn the pin', () async {
                      final line = await learnPin();
                      setState(() => out = '$line\n\nOnly meaningful while this app is not intercepted.');
                    }),
                  ]),
                  const SizedBox(height: 16),
                  Text(out, style: const TextStyle(color: Color(0xFF000000), fontSize: 14)),
                ],
              ),
            ),
          ),
        ),
      );
}
