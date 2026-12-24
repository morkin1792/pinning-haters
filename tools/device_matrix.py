#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Runs the fixture apps through every module configuration on one phone and prints the result as a
Markdown table, each verdict compared with what that configuration should give.

This is the check to run on a phone the module has not seen before (another Android version, another
root manager): it needs no knowledge of the module, only adb, the module installed and the fixture
APKs. A cell that differs from the expectation is the finding.

    PH_DEVICE=<adb serial> tools/device_matrix.py [--proxy <ip:port>] [--fetch-proxy <ip:port>] [--out results.md]
        [--testapp tests/test-app/build-manual/app-debug.apk] [--flutterapp <apk>] [--unityapp <apk>]
        [--pin <unlock pin>]

Scenarios for the test app (dev.pinninghaters.testapp):
  untargeted          the package is not in the config; the app talks straight to the servers
  targeted            in the config, no redirect: every override, real network
  proxy               + redirect to --proxy, real_chain off: interception, the app sees the proxy's certificates
  proxy+real_chain    + redirect, real_chain on (the default): interception, the app sees the real certificates
The last two need --proxy (an interception proxy; an ordinary listener is enough). `untargeted` and `targeted` need the phone itself to reach the internet, because the app
connects directly; `proxy+real_chain` needs it too, for the module's own certificate fetch, unless
--fetch-proxy names a plain HTTP proxy the phone can reach (it becomes `real_chain_proxy`). What
cannot run is reported as pending instead of as a failure.

The Flutter fixture is given the test host's current leaf fingerprint, read from this machine and
written into the app's saved-pin file as root, so its APK does not go stale when the host renews its
certificate.

The mutual-TLS checks need tests/test-app/mtls/serve.sh running on the phone; without it they SKIP.
The phone's config.json is restored at the end.
"""
import argparse
import hashlib
import json
import os
import re
import socket
import ssl
import subprocess
import sys
import tempfile
import time

TESTAPP = "dev.pinninghaters.testapp"
FLUTTER = "dev.pinninghaters.flutterapp"
UNITY = "dev.pinninghaters.unityapp"
CONFIG = "/data/adb/pinning_haters/config.json"
P, F, S = "PASS", "FAIL", "SKIP"

# check -> expected verdict per scenario. None: no expectation (depends on the network or the build).
EXPECT = {
    #                         untargeted targeted proxy  proxy+real_chain
    "custom_trustmanager":   (F, P, P, P),
    "nsc_pins":              (F, P, P, P),
    "okhttp_pinner":         (F, P, P, P),
    "okhttp_real_pins":      (P, P, P, P),
    "untrusted_chain":       (F, P, P, P),
    # Untargeted it fails before its own check: the fixture's NSC pins the test host to a wrong key.
    "post_handshake_digest": (F, P, F, P),
    "static_openssl":        (F, P, P, P),
    "static_openssl_pins":   (None, None, F, P),
    "dynamic_openssl":       (None, None, F, P),
    "static_mbedtls":        (F, P, P, P),
    "bundled_conscrypt":     (F, P, P, P),
    "bundled_conscrypt_pins": (F, P, F, P),
    # Trusts only the public roots in its own library; the proxy's CA gets there with real_chain.
    "rust_roots":            (P, P, F, P),
    # Pins in Rust and Go code, over roots Android has no say in: only the real chain passes.
    "rust_pins":             (P, P, F, P),
    "go_pins":               (P, P, F, P),
    "cronet_pins":           (F, P, P, P),
    "http_engine_pins":      (F, P, P, P),  # SKIP where Android has no HttpEngine
    "client_cert":           (None, None, None, None),
    "client_cert_keystore":  (None, None, None, None),
    "webview":               (F, P, P, P),
    "webview_certificate":   (P, P, F, P),
    "dart_post_handshake":   (None, None, F, P),
    "dart_bad_cert_callback": (None, None, P, P),
    "unity_system_trust":    (P, P, P, P),
    "unity_cert_handler":    (F, P, P, P),
    # trust_proxy_ca did its mount where the matrix asks for it (the proxy column), and an app that
    # did not ask keeps a clean mount list.
    "unity_ca_mounted":      (F, F, P, F),
    "dotnet_system_trust":   (P, P, P, P),
    "dotnet_callback":       (F, P, P, P),
    "dotnet_sslstream":      (F, P, P, P),
    "dotnet_servicepoint":   (F, P, P, P),
    "csharp_tls_bouncycastle": (F, P, P, P),
}
SCENARIOS = ["untargeted", "targeted", "proxy", "proxy+real_chain"]
NEEDS_DIRECT = {"untargeted", "targeted", "proxy+real_chain"}
NEEDS_PROXY = {"proxy", "proxy+real_chain"}


def strip_comments(text):
    """The module accepts // and /* */ comments in config.json; Python's json does not."""
    return re.sub(r'"(?:\\.|[^"\\])*"|//[^\n]*|/\*.*?\*/', lambda m: m.group(0) if m.group(0).startswith('"') else "",
                  text, flags=re.S)


def fixture_of(check):
    if check.startswith("dart_"):
        return FLUTTER
    if check.startswith(("unity_", "dotnet_", "csharp_")):
        return UNITY
    return TESTAPP


def read_verdicts(log, tag, reasons):
    """The verdicts a fixture logged. `reasons` keeps the text after each one, which tells a pin that
    held from a network that was down."""
    found = re.findall(tag + r" ([a-z_]+) (PASS|FAIL|SKIP)(?:: (.*))?", log)
    reasons.update((check, why.strip()) for check, _, why in found)
    return {check: verdict for check, verdict, _ in found}


class Phone:
    def __init__(self, serial):
        self.serial = serial
        self.reasons = {}

    def adb(self, *args, timeout=120):
        return subprocess.run(["adb", "-s", self.serial, *args], capture_output=True, text=True, timeout=timeout).stdout

    def sh(self, cmd, timeout=120):
        return self.adb("shell", cmd, timeout=timeout)

    def su(self, cmd, timeout=120):
        return self.adb("shell", "su -c '" + cmd.replace("'", "'\\''") + "'", timeout=timeout)

    def read_config(self):
        text = self.su("cat " + CONFIG)
        return json.loads(strip_comments(text)) if text.strip() else {"version": 2, "packages": {}}

    def write_config(self, cfg):
        with tempfile.NamedTemporaryFile("w", suffix=".json", delete=False) as f:
            json.dump(cfg, f, indent=2)
        try:
            self.adb("push", f.name, "/data/local/tmp/ph-matrix.json")
        finally:
            os.unlink(f.name)
        self.su("mkdir -p /data/adb/pinning_haters && cp /data/local/tmp/ph-matrix.json %s && chmod 600 %s && rm /data/local/tmp/ph-matrix.json" % (CONFIG, CONFIG))

    def installed(self, package):
        return ("package:" + package) in self.sh("pm list packages " + package)

    def direct_internet(self):
        # 443, the port the fixtures use: some networks answer nothing on 80 yet pass TLS.
        return any(self.reaches("example.org:443") for _ in range(2))

    def reaches(self, hostport):
        host, port = hostport.rsplit(":", 1)
        return "ok" in self.sh("toybox nc -w 4 %s %s </dev/null >/dev/null 2>&1 && echo ok" % (host, port), timeout=30)


def launch(phone, package, start):
    """Start a fixture; returns the logcat options that read its lines only. `logcat -c` alone is not
    enough: it can leave lines of the previous run behind, "done" included."""
    phone.sh("am force-stop %s; logcat -c; sleep 1" % package)
    since = phone.sh("date +'%m-%d %H:%M:%S.000'").strip()
    phone.sh("cd /; %s >/dev/null 2>&1" % start)
    return "logcat -d -T '%s' " % since


def run_testapp(phone, wait=150):
    logcat = launch(phone, TESTAPP, "am start -n %s/.MainActivity --ez run true" % TESTAPP)
    verdicts = {}
    deadline = time.time() + wait
    while time.time() < deadline:
        time.sleep(5)
        out = phone.sh(logcat + "-s pinning-haters-test:I AndroidRuntime:E")
        verdicts = read_verdicts(out, "pinning-haters-test:", phone.reasons)
        # Another app crashing in the background also logs under AndroidRuntime: only ours counts.
        if "webview" in verdicts or ("Process: " + TESTAPP) in out:
            break
    phone.sh("am force-stop " + TESTAPP)
    return verdicts


def leaf_sha1(host):
    """SHA-1 of the leaf the host presents to this machine, or None."""
    try:
        return hashlib.sha1(ssl.PEM_cert_to_DER_cert(ssl.get_server_certificate((host, 443), timeout=15))).hexdigest()
    except Exception:
        return None


def proxy_forwards(hostport):
    """Whether the proxy fetches real pages, asked from this machine; None when it cannot be asked.
    A proxy whose own upstream is down still completes every handshake and answers 200 with its error
    page: the TLS verdicts stand, but an app gets no real answer from any server."""
    host, port = hostport.rsplit(":", 1)
    ctx = ssl.create_default_context()
    ctx.check_hostname, ctx.verify_mode = False, ssl.CERT_NONE
    body = b""
    try:
        with socket.create_connection((host, int(port)), timeout=20) as raw, \
                ctx.wrap_socket(raw, server_hostname="example.org") as tls:
            tls.sendall(b"GET / HTTP/1.1\r\nHost: example.org\r\nConnection: close\r\n\r\n")
            while chunk := tls.recv(65536):
                body += chunk
    except OSError:  # a close without close_notify lands here too, after the page
        pass
    return b"Example Domain" in body if body else None


def save_flutter_pin(phone, host, pin):
    """The file the app's "Learn the pin" writes, owned by the app, so the app reads it as its own."""
    d = "/data/user/0/%s/code_cache" % FLUTTER
    phone.su("u=$(stat -c %%u /data/user/0/%s) && mkdir -p %s && echo %s > %s/ph_pin_%s.txt && chown $u:$u %s %s/ph_pin_%s.txt && chmod 600 %s/ph_pin_%s.txt"
             % (FLUTTER, d, pin, d, host, d, d, host, d, host))


def run_flutter(phone, wait=45):
    logcat = launch(phone, FLUTTER, "am start -n %s/.MainActivity" % FLUTTER)
    verdicts = {}
    deadline = time.time() + wait
    while time.time() < deadline and len(verdicts) < 2:
        time.sleep(4)
        verdicts = read_verdicts(phone.sh(logcat + "-s flutter:I"), "PH_FLUTTER", phone.reasons)
    phone.sh("am force-stop " + FLUTTER)
    return verdicts


def run_unity(phone, wait=240):
    logcat = launch(phone, UNITY, "monkey -p %s -c android.intent.category.LAUNCHER 1" % UNITY)
    verdicts = {}
    deadline = time.time() + wait
    log = ""
    while time.time() < deadline and "PH_UNITY done" not in log:
        time.sleep(4)
        log = phone.sh(logcat + "-s Unity:I")
        verdicts = read_verdicts(log, "PH_UNITY", phone.reasons)
    if verdicts:
        # Counted against init's list: another module may keep its own folder of certificates there.
        everyone, app = (int(phone.su("grep -c \"/cacerts .* - tmpfs \" /proc/%s/mountinfo" % pid).strip() or 0)
                         for pid in ("1", "$(pidof %s)" % UNITY))
        verdicts["unity_ca_mounted"] = P if app > everyone else F
        phone.reasons["unity_ca_mounted"] = "%d in the app, %d in init" % (app, everyone)
    phone.sh("am force-stop " + UNITY)
    return verdicts


def coverage(phone, package):
    newest = phone.su("ls -t /data/adb/pinning_haters/log/ | grep '^%s-' | head -1" % package).strip()
    if not newest:
        return []
    out = phone.su("grep coverage /data/adb/pinning_haters/log/" + newest)
    lines = set()
    for m in re.finditer(r"surface=(\w+) present=yes reachable=(yes|no)(?: applied=([\d/]+))?(?: reason=(\S+))?", out):
        surface, reach, applied, reason = m.groups()
        lines.add("%s: %s" % (surface, "applied " + applied if reach == "yes" and applied else "applied" if reach == "yes" else "not reached (%s)" % (reason or "see log")))
    return sorted(lines)


def scenario_config(base, scenario, proxy, fetch_proxy):
    cfg = json.loads(json.dumps(base))
    cfg.setdefault("packages", {})
    cfg.setdefault("log", {})["enabled"] = True
    # The phone's own real_chain_proxy may be long gone; the header says "fetched directly" without one.
    cfg["real_chain_proxy"] = fetch_proxy or ""
    # The phone owner's global choices (stealth tier, surfaces switched off) would skew every row:
    # the matrix measures the module's defaults.
    for key in ("stealth", "surfaces", "aot", "hide", "relax_hostname_verification", "real_chain"):
        cfg.pop(key, None)
    for package in (TESTAPP, FLUTTER, UNITY):
        cfg["packages"].pop(package, None)
        if scenario == "untargeted":
            continue
        rule = {}
        if scenario in NEEDS_PROXY:
            rule["redirect"] = proxy
        if scenario in NEEDS_PROXY:
            rule["real_chain"] = scenario == "proxy+real_chain"
        if package == UNITY and scenario == "proxy":
            rule["trust_proxy_ca"] = True
        cfg["packages"][package] = rule
    return cfg


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--proxy")
    ap.add_argument("--fetch-proxy")
    ap.add_argument("--flutter-host", default="example.com", help="the host the Flutter fixture was built for")
    ap.add_argument("--out")
    ap.add_argument("--testapp")
    ap.add_argument("--flutterapp")
    ap.add_argument("--unityapp")
    ap.add_argument("--pin")
    args = ap.parse_args()
    serial = os.environ.get("PH_DEVICE")
    if not serial:
        sys.exit("set PH_DEVICE to the adb serial")
    phone = Phone(serial)
    if "device" not in phone.adb("get-state"):
        sys.exit("adb does not see %s as an authorised device" % serial)

    original = phone.read_config()  # before anything changes on the phone: a parse error stops here
    stay_on = phone.sh("settings get global stay_on_while_plugged_in").strip()
    phone.sh("svc power stayon true; input keyevent KEYCODE_WAKEUP; sleep 1; input keyevent 82" + ("; input text %s; input keyevent 66" % args.pin if args.pin else ""))
    for apk in (args.testapp, args.flutterapp, args.unityapp):
        if apk:
            out = subprocess.run(["adb", "-s", serial, "install", "-r", apk], capture_output=True, text=True, timeout=300)
            # A fixture from a release is signed by whoever built it: replace one signed differently.
            other = re.search(r"Existing package (\S+) signatures do not match", out.stdout + out.stderr)
            if other and other.group(1).startswith("dev.pinninghaters."):
                phone.adb("uninstall", other.group(1))
                out = subprocess.run(["adb", "-s", serial, "install", apk], capture_output=True, text=True, timeout=300)
            if "Success" not in out.stdout:
                phone.sh("settings put global stay_on_while_plugged_in " + (stay_on if stay_on.isdigit() else "0"))
                sys.exit("installing %s failed: %s" % (apk, (out.stdout + out.stderr).strip()[-300:]))
    model = phone.sh("getprop ro.product.model").strip()
    release = phone.sh("getprop ro.build.version.release").strip()
    api = phone.sh("getprop ro.build.version.sdk").strip()
    version = phone.su("sed -n s/^version=//p /data/adb/modules/pinning_haters/module.prop").strip() or "module not installed"
    have_test, have_flutter, have_unity = phone.installed(TESTAPP), phone.installed(FLUTTER), phone.installed(UNITY)
    direct = phone.direct_internet()
    proxy_ok = bool(args.proxy) and phone.reaches(args.proxy)
    if proxy_ok and proxy_forwards(args.proxy) is False:
        proxy_note = " reachable, but **it answers with its own error page** (its upstream is down)"
    else:
        proxy_note = " reachable" if proxy_ok else " **not reachable**"
    fetch_ok = bool(args.fetch_proxy) and phone.reaches(args.fetch_proxy)
    flutter_pin = leaf_sha1(args.flutter_host) if have_flutter else None
    if flutter_pin:
        save_flutter_pin(phone, args.flutter_host, flutter_pin)

    results, reasons, cover, skipped = {}, {}, {}, {}
    try:
        for scenario in SCENARIOS:
            if scenario in NEEDS_PROXY and not proxy_ok:
                skipped[scenario] = "no --proxy given" if not args.proxy else "the phone cannot reach %s" % args.proxy
                continue
            if scenario in NEEDS_DIRECT and not direct and not (scenario == "proxy+real_chain" and fetch_ok):
                skipped[scenario] = "the phone has no direct internet access" + (
                    "" if scenario != "proxy+real_chain" else " and no reachable --fetch-proxy")
                continue
            phone.write_config(scenario_config(original, scenario, args.proxy, args.fetch_proxy if fetch_ok else None))
            verdicts = {}
            phone.reasons = reasons[scenario] = {}
            if have_test:
                verdicts.update(run_testapp(phone))
                if scenario != "untargeted":
                    cover[scenario] = coverage(phone, TESTAPP)
            if have_flutter:
                verdicts.update(run_flutter(phone))
                if scenario != "untargeted":
                    cover[scenario] = sorted(set(cover.get(scenario, []) + coverage(phone, FLUTTER)))
            if have_unity:
                verdicts.update(run_unity(phone))
                if scenario != "untargeted":
                    cover[scenario] = sorted(set(cover.get(scenario, []) + coverage(phone, UNITY)))
            results[scenario] = verdicts
    finally:
        phone.write_config(original)
        phone.sh("settings put global stay_on_while_plugged_in " + (stay_on if stay_on.isdigit() else "0"))

    out = ["## %s, Android %s (API %s), module %s" % (model, release, api, version), ""]
    out.append("Direct internet from the phone: %s. Proxy: %s. Real chains fetched %s." % (
        "yes" if direct else "**no**",
        (args.proxy + proxy_note) if args.proxy else "none given",
        "through " + args.fetch_proxy if fetch_ok else "directly"))
    if not have_test:
        out.append("The test app is not installed (--testapp).")
    if not have_flutter:
        out.append("The Flutter fixture is not installed (--flutterapp); its two checks are missing below.")
    if not have_unity:
        out.append("The Unity fixture is not installed (--unityapp); its checks are missing below.")
    out += ["", "| check | " + " | ".join(SCENARIOS) + " |", "|---|" + "---|" * len(SCENARIOS)]
    mismatches = []
    installed = {TESTAPP: have_test, FLUTTER: have_flutter, UNITY: have_unity}
    for check, expected in EXPECT.items():
        # A fixture that is installed but logged nothing for a check is a failure to report, not a
        # row to drop (a crash, or an older fixture without that check).
        if not installed[fixture_of(check)] or len(skipped) == len(SCENARIOS):
            continue
        cells = []
        for i, scenario in enumerate(SCENARIOS):
            if scenario in skipped:
                cells.append("pending")
                continue
            got = results[scenario].get(check, "no verdict")
            want = expected[i]
            if want is None or got == want or got == S:
                cells.append(got)
            else:
                cells.append("**%s** (expected %s)" % (got, want))
                mismatches.append("  - `%s`, %s: %s" % (check, scenario, reasons[scenario].get(check) or "no text"))
        out.append("| `%s` | %s |" % (check, " | ".join(cells)))
    out.append("")
    for scenario, why in skipped.items():
        out.append("- `%s` is pending: %s." % (scenario, why))
    out.append("- %d cell(s) differ from the expectation:" % len(mismatches) if mismatches else "- Every cell that ran matches the expectation.")
    out += mismatches
    for scenario, lines in cover.items():
        out += ["", "Surfaces in `%s`: %s." % (scenario, "; ".join(lines) if lines else "no log (is logging on?)")]
    text = "\n".join(out) + "\n"
    print(text)
    if args.out:
        with open(args.out, "a") as f:
            f.write(text + "\n")
    sys.exit(1 if mismatches else 0)


if __name__ == "__main__":
    main()
