# 🔓 pinning-haters

[![Latest version](https://img.shields.io/github/v/release/morkin1792/pinning-haters?label=version)](../../releases/latest) [![Build](https://github.com/morkin1792/pinning-haters/actions/workflows/build.yml/badge.svg)](../../actions/workflows/build.yml)


See what an Android app sends over HTTPS, even when it pins its certificates.
**Install the module, pick the app, point it at your proxy.**

<p align="center">
  <img src="docs/img/pinning.png" alt="HTTP Toolkit's SSL Pinning Demo with every request green, next to Burp showing the app's decrypted traffic" width="100%">
</p>

## ✨ Why this one

- 🧩 **Nothing to script or rebuild.** No Frida, no patched APK, no Xposed. Pick apps from a list on
  the phone; the choice survives reboots.
- 🤫 **Quiet by default.** A check that compares a library's code in memory with the file on disk finds
  nothing changed. [How that works](docs/detection-model.md).
- 📚 **Covers what apps really use.** Java and Kotlin, OkHttp, TrustKit, WebView, Cronet, Flutter, Unity,
  Go, Rust, and OpenSSL, BoringSSL, mbedTLS or wolfSSL inside the app.
- 📡 **Brings the traffic to your proxy**, even from apps that ignore the system proxy. No VPN and no
  CA certificate to install.
- 🎭 **Handles pinning the app wrote itself.** The app is shown the real server's certificates, so its own
  check passes. [What that costs](docs/tradeoffs.md).

```mermaid
flowchart LR
    app["📱 The app"] -->|HTTPS| proxy["🔍 Your proxy"]
    proxy -->|HTTPS| server["🌐 The real server"]
    server -.->|real certificates| module["🔓 pinning-haters"]
    module -.->|"its checks pass"| app
```

## 🚀 Get started

1. **Install.** Flash the zip from the [Releases page](https://github.com/morkin1792/pinning-haters/releases)
   in your root manager and reboot once.
2. **Pick an app.** Open the module's page in KernelSU or APatch, add the app and press Save.
3. **Open the app.** Force-stop it first if it was running.

| 👆 Pick the app | 📡 Give it your proxy | ✅ See what was reached |
|:---:|:---:|:---:|
| <img src="docs/img/pick-app.png" alt="The module's page: searching for an app, with an Add button on each result" width="270"> | <img src="docs/img/webui.png" alt="The options of one app: stealth tier, proxy redirect set to 192.168.1.10:8080, relay and real chain" width="270"> | <img src="docs/img/logs.png" alt="The Logs section: a summary of the pinning surfaces that were reached, above the log lines" width="270"> |

- **Traffic not reaching your proxy?** Fill in **Proxy redirect** with your proxy's `ip:port`.
  [Details](docs/reference.md#apps-that-ignore-the-system-proxy).
- **Still pinned?** Turn on **Logs**, open the app again and read the summary. "Present, not reached"
  says why and, when a louder tier would help, which one to set for that app. [Every line explained](docs/coverage.md).

<details>
<summary>🧙 <b>On Magisk</b></summary>

Magisk has no module pages. Write the same choices to `/data/adb/pinning_haters/config.json` as root
([step by step](docs/reference.md#magisk-edit-the-json-over-adb)):

```json
{
  "version": 2,
  "packages": { "com.example.app": { "redirect": "192.168.1.10:8080" } },
  "log": { "enabled": true }
}
```

</details>

## 📋 What you need

- 🤖 Android 11 to 16, arm64.
- 🔑 Root with Zygisk. Tested with Zygisk Next and BreZygisk, a fork of ReZygisk
  ([on these phones](docs/device-matrix.md#results)). Others may work too, such as the original one
  that comes with Magisk.

## 🚧 What it does not do

- 🙈 **Hide root.** Add [rootcheck-haters](https://github.com/morkin1792/rootcheck-haters) when an app
  checks for root.
- 🛡️ **Beat every protection.** An app with its own tamper detection can still notice it.
  [What detects it](docs/threat-model.md).
- 🧱 **Reach every check.** Hardware-backed checks and 32-bit ARM apps are out of reach.
  [Full list](docs/known-limitations.md).

## 📖 Documentation

- [Reference](docs/reference.md): every config key, the hosts, the log format, build and test commands.
- [Trade-offs](docs/tradeoffs.md): what each option gives and costs, in plain language.
- [Stealth tiers](docs/stealth-tiers.md): `max`, `balanced`, `compat`.
- [Changelog](CHANGELOG.md) and [disclaimer](DISCLAIMER.md).

<details>
<summary>🛠️ <b>For contributors</b></summary>

| Document | Contents |
|---|---|
| [docs/architecture.md](docs/architecture.md) | Components, wire protocol, the GOT edges, the DEX path. |
| [docs/adding-hooks.md](docs/adding-hooks.md) | Hooks are data: adding a target. |
| [docs/testing.md](docs/testing.md) | Host tests, the manual matrix, the release check. |
| [docs/device-matrix.md](docs/device-matrix.md) | Checking a new phone with the fixture apps; results; pending checks. |
| [docs/android-versions.md](docs/android-versions.md) | Verification record per API level and device. |
| [docs/backlog.md](docs/backlog.md) | Ideas written down and not scheduled. |
| [AGENTS.md](AGENTS.md) | Decision log. |

</details>

## ⚖️ License

GPL-3.0-or-later. See `LICENSE`. The vendored `nlohmann/json` header (`module/jni/config/json.hpp`)
is MIT.
