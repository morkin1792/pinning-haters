#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-3.0-or-later
# Launches a list of installed apps with the module targeting them and prints, per app, what the
# module found: the pinning surfaces it patched or could not reach, the servers whose real chain it
# fetched (the hosts the app talked TLS to through the stacks it covers), how many connections were
# sent to the proxy, and the usual reasons an app shows nothing (excluded by the root manager, or
# gone a few seconds after launch). Whether the traffic is readable is then a look at the proxy's
# history for those hosts.
#
#   PH_DEVICE=<serial> tools/app_survey.sh <proxy-ip:port> <seconds-per-app> <package>...
#
# The phone's config.json is restored at the end. Needs adb, python3, logging is turned on for the run.
set -euo pipefail
dev=${PH_DEVICE:?set PH_DEVICE to the adb serial}
proxy=${1:?proxy ip:port}; wait=${2:?seconds per app}; shift 2
# A proxy whose own upstream is down (a dead SOCKS tunnel) completes every handshake and answers 200
# with its error page. The requests still show in its history, but no app gets a real answer.
page=$(curl -sk -m 20 --connect-to "example.org:443:$proxy" https://example.org/ 2>/dev/null || true)
if [ -n "$page" ] && ! grep -q "Example Domain" <<<"$page"; then
    echo "WARNING: $proxy does not return real pages (example.org came back as something else)."
    echo "Check the proxy's upstream or SOCKS setting: apps below get no real answer from any server."
    echo
fi
adb() { command adb -s "$dev" "$@"; }
cfg=/data/adb/pinning_haters/config.json
tmp=$(mktemp -d); trap 'rm -rf "$tmp"' EXIT
put() { adb push "$1" /data/local/tmp/ph-survey.json >/dev/null; adb shell "su -c 'cp /data/local/tmp/ph-survey.json $cfg && chmod 600 $cfg && rm /data/local/tmp/ph-survey.json'"; }
adb shell "su -c 'cat $cfg'" > "$tmp/before.json"
stay_on=$(adb shell settings get global stay_on_while_plugged_in | tr -dc 0-9); stay_on=${stay_on:-0}
trap 'put "$tmp/before.json"; adb shell "settings put global stay_on_while_plugged_in $stay_on"; rm -rf "$tmp"' EXIT
python3 - "$tmp" "$proxy" "$@" <<'PY'
import json, re, sys
tmp, proxy, apps = sys.argv[1], sys.argv[2], sys.argv[3:]
text = open(tmp + "/before.json").read()
# The module accepts // and /* */ comments; json does not.
text = re.sub(r'"(?:\\.|[^"\\])*"|//[^\n]*|/\*.*?\*/', lambda m: m.group(0) if m.group(0).startswith('"') else "", text, flags=re.S)
cfg = json.loads(text) if text.strip() else {"version": 2, "packages": {}}
for app in apps:
    cfg.setdefault("packages", {}).setdefault(app, {})["redirect"] = proxy
cfg.setdefault("log", {})["enabled"] = True
json.dump(cfg, open(tmp + "/survey.json", "w"), indent=2)
PY
put "$tmp/survey.json"
excluded=$(adb shell "su -c 'cat /data/adb/ap/package_config 2>/dev/null; magisk --denylist ls 2>/dev/null'" | tr -d '\r' || true)
adb shell "svc power stayon true; input keyevent KEYCODE_WAKEUP"
for app in "$@"; do
    echo "## $app"
    if ! adb shell pm list packages "$app" | grep -q "package:$app\$"; then echo "- not installed"; echo; continue; fi
    if echo "$excluded" | grep -qE "^$app(,1,|\|)"; then echo "- excluded by the root manager: no module is loaded into it"; fi
    adb shell "cd /; am force-stop $app; monkey -p $app -c android.intent.category.LAUNCHER 1 >/dev/null 2>&1"
    sleep "$wait"
    uid=$(adb shell "dumpsys package $app 2>/dev/null | grep -m1 -oE 'userId=[0-9]+'" | tr -d '\r' | cut -d= -f2 || true)
    [ -n "$(adb shell pidof "$app" | tr -d '\r')" ] || echo "- not running ${wait}s after launch (root or tamper detection, or a crash)"
    adb shell "su -c '
        f=/data/adb/pinning_haters/log/\$(ls -t /data/adb/pinning_haters/log/ | grep \"^$app-\" | head -1)
        [ -f \"\$f\" ] || { echo \"- no module log: the module was not loaded into this app\"; exit 0; }
        echo \"- surfaces:\"
        grep coverage \"\$f\" | grep -vE \"present=no|surface=(aot|deferred_load|java_dex|client_cert|hostname_verifier) \" | sed -E \"s/^.*surface=/    /; s/ present=yes//; s/ dex_size=[0-9]+//; s/ note=.*//\" | sort -u
        echo \"- real chain fetched for: \$(grep -oE \"peer_chain\\] [^ ]+:[0-9]+: real chain\" \"\$f\" | cut -d\" \" -f2 | sed s/:\\\$// | sort -u | tr \"\\n\" \" \")\"
        grep -E \"client_cert\\] [^g]\" \"\$f\" | sed -E \"s/^.*client_cert\\] /- client certificate: /\" | sort -u
        echo \"- connections sent to the proxy (443 / 80): \$(iptables -t nat -L ph_$uid -v -n 2>/dev/null | awk \"NR==3{a=\\\$1} NR==4{b=\\\$1} END{print a+0, b+0}\")\"
    '" | tr -d '\r'
    adb shell "am force-stop $app"
    echo
done
