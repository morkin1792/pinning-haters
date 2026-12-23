# Unity fixture

Every request stack a Unity game can use, one check each, verdicts in logcat (tag `Unity`) as
`PH_UNITY <check> PASS|FAIL: <detail>`, then `PH_UNITY done`. Every pin matches no real key, so a
pinned check fails wherever it runs unless something turns the pin off; nothing goes stale when a
server renews its certificate.

| check | stack | passes with the module because of |
|---|---|---|
| `unity_system_trust` | `UnityWebRequest`, no handler (libunity's curl over UnityTLS, roots from the system CA folder) | `unity_il2cpp` (UnityTls table), or `trust_proxy_ca`, or the CA already in the system store |
| `unity_cert_handler` | `UnityWebRequest` with a `CertificateHandler` pinning a key, as Unity's documentation shows | `unity_il2cpp` |
| `dotnet_system_trust` | .NET `HttpClient`, no callback (Mono's class library over UnityTLS) | `unity_il2cpp` (.NET part) |
| `dotnet_callback` | `HttpClient` with `ServerCertificateCustomValidationCallback` | `unity_il2cpp` (.NET part) |
| `dotnet_sslstream` | raw `SslStream` with a `RemoteCertificateValidationCallback` | `unity_il2cpp` (.NET part) |
| `dotnet_servicepoint` | `HttpWebRequest` with `ServicePointManager.ServerCertificateValidationCallback` | `unity_il2cpp` (.NET part) |
| `csharp_tls_bouncycastle` | TLS written in C# (BouncyCastle), as some HTTP plugins ship it | `unity_il2cpp` (C# TLS part) |

The host is example.org unless the launch intent says otherwise:
`adb shell am start -n dev.pinninghaters.unityapp/com.unity3d.player.UnityPlayerGameActivity --es host <name>`.

## Build

Only the scripts live here; the Unity project around them is not checked in (it is large and
version-bound). Built with Unity 6000.7.0f1 and Android Build Support:

1. Create a project from the Universal 3D template and switch the build profile to Android.
2. Copy `Assets/PinningTest` into its `Assets/`, and put BouncyCastle's `netstandard2.0` library in
   `Assets/Plugins/` (NuGet `BouncyCastle.Cryptography` 2.4.0, MIT; not checked in:
   `curl -L https://www.nuget.org/api/v2/package/BouncyCastle.Cryptography/2.4.0`, then take
   `lib/netstandard2.0/BouncyCastle.Cryptography.dll` out of the zip).
3. Build with **pinning-haters > Build Android APK**, or create `ph-build.request` in the project
   folder while the Editor is open; `ph-build.result` reports the outcome. The script sets IL2CPP,
   ARM64 and the package name `dev.pinninghaters.unityapp`, and writes `Builds/unityapp.apk`.

`PinningCheck` adds itself to the first scene, so no scene editing is needed.
