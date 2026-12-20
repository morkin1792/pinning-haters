# Unity fixture

Two `UnityWebRequest` checks for `tools/device_matrix.py`, verdicts in logcat (tag `Unity`):

| check | what it is | passes with the module because of |
|---|---|---|
| `unity_system_trust` | plain request, no handler: UnityTLS trusts the system CA folder | `trust_proxy_ca` |
| `unity_cert_handler` | a `CertificateHandler` that pins a public key matching nothing, written the way Unity's documentation shows | `unity_il2cpp` (surface `foreign_runtime`) |
| `dotnet_system_trust` | .NET `HttpClient`, no callback: Mono's class library, TLS through UnityTLS | `unity_il2cpp` (.NET part) or `trust_proxy_ca` |
| `dotnet_callback` | .NET `HttpClient` whose `ServerCertificateCustomValidationCallback` pins a key matching nothing | `unity_il2cpp` (.NET part) |

Untargeted, `unity_cert_handler` and `dotnet_callback` fail on any network, which is the point.

## Build

Only the two scripts live here; the Unity project around them is not checked in (it is large and
version-bound). Built with Unity 6000.7.0f1 and Android Build Support:

1. Create a project from the Universal 3D template and switch the build profile to Android.
2. Copy `Assets/PinningTest` into its `Assets/`.
3. Build with **pinning-haters > Build Android APK**, or create `ph-build.request` in the project
   folder while the Editor is open; `ph-build.result` reports the outcome. The script sets IL2CPP,
   ARM64 and the package name `dev.pinninghaters.unityapp`, and writes `Builds/unityapp.apk`.

`PinningCheck` adds itself to the first scene, so no scene editing is needed.
