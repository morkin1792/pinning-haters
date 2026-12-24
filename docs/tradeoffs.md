# What each feature gives you, and what it costs

Plain-language version of the design documents. One row per thing you can turn on. "Traces in the
app" means what a suspicious app could find if it went looking; none of it is visible to an app that
does not look.

## Always on for an app you target

| Feature | What you get | What it costs |
|---|---|---|
| Trust override (`platform_tls`) | The app accepts your proxy's certificate wherever it uses Android's built-in TLS. Covers most Java and Kotlin apps, React Native, Xamarin and .NET. | One pointer changed in a system library inside the app. The app's own certificate check still runs and still says "no"; only the answer is discarded. An app that compares its own "no" with the fact that the connection worked could notice. |
| Library patches (`okhttp_pinner`, `certificate_transparency`, `chromium`, `cronet_pins`, `pin_reporting`) | Pinning that libraries do after the connection is up stops firing: OkHttp, Cronet, WebView, TrustKit's reporting. | A handful of methods in the app's code are replaced in memory. The app starts slower, because its pre-compiled code is thrown away at each launch. An app that hashes its own code in memory would see a difference; almost none do. |
| Bundled TLS (`bundled_tls`, `flutter`, `static_boringssl`, `static_openssl`, `go_tls`, `rust_tls`) | Flutter apps and apps that ship their own OpenSSL, BoringSSL, mbedTLS or wolfSSL accept the proxy too, and so do apps whose TLS is written in Go, in Rust (rustls), in Java or in Kotlin (BouncyCastle, Ktor). | A few pointers changed in the app's own library per TLS stack. App libraries are the first place a protection SDK checks. For the Java and Kotlin ones, a few methods replaced in memory, as in the row above. |
| Android's built-in Cronet (`http_engine`, Android 14 and later, 13 with an updated system module) | Apps that use Android's `HttpEngine` accept the proxy, pins included. Seen working on Android 13 and 16. | Your proxy's certificate sits in a trust store that Cronet keeps for tests, and one native method of a system library points elsewhere. Only an app that knows these internals would find either. If the proxy is set but off, each app start waits up to a second and a half for it. |
| Real chain (`real_chain`), can be turned off per app | Pinning the app wrote by hand passes, in Java, in Flutter's Dart, in Go, in Rust and in native code over a bundled OpenSSL. This is what makes "pinning is off and it still refuses" go away. The app's own check now says "yes" by itself, which also removes the trace described in the first row. | The phone opens one extra connection of its own to each server (about once an hour per server) to read its real certificates. That connection does not go through your interception proxy: the server sees it coming from the phone. If the phone has no internet of its own, give a plain HTTP proxy (`real_chain_proxy`); without one the feature simply does nothing. The first connection to each server waits a moment for that fetch. |

## Off until you turn it on, per app

| Feature | What you get | What it costs |
|---|---|---|
| Proxy redirect (`redirect`) | The app's web traffic goes to your proxy even if the app ignores the phone's proxy setting. No VPN and no phone-wide proxy to forget about later. An ordinary proxy listener is enough: a small relay in the module tells the proxy where each connection was going, and the log says when one went nowhere. | If the proxy is off, the app has no internet. The relay listens on one port inside the phone; it is placed where a port scan does not find it. Everything the app sends on those ports reaches the proxy, including SDK traffic you may not want to touch. Non-web protocols on those ports break. |
| Extra ports (`redirect_ports`) | The same for an API that is not on port 80 or 443. | The same, for those ports. |
| Proxy CA for system-store apps (`trust_proxy_ca`) | A second way in for code that checks certificates against the phone's CA files itself, as Go does. The real chain normally makes it unnecessary. It helps when the real chain is off or the app was built with a release the module does not know. A pin the app wrote stays. Nothing to set up: the CA is taken from the proxy. | The app's list of mounts shows one extra line (a `tmpfs` on the CA folder). An app that inspects its own mounts can see it. It turns itself on only for a Go app whose real chain is off. |
| Client certificate (`export_client_cert`) | For servers that demand a certificate from the app (mutual TLS): the app's certificate and private key are saved so you can load them into your proxy. | A private key is written to a root-only folder on the phone. It only works when the key is ordinary app data; a key kept in the phone's secure hardware cannot be copied by anything. |
| Logs (`log.enabled`) | A per-launch report of what was found and what was patched, and the reason when something was not. | One extra file handle inside the app while it runs, and files on the phone (root-only). |
| Relaxed host names (`relax_hostname_verification`) | A proxy certificate with the wrong name is accepted, also where the app checks the name with its own code. | Rarely needed. A few more patched methods, one per name checker in the app. |
| Unity games' and old Xamarin apps' own pinning (`foreign_runtime`, on) | A Unity game that pins in C#, with a `CertificateHandler`, with .NET's `HttpClient`/`ServicePointManager` callbacks or in BouncyCastle's TLS, accepts the proxy. So does an old Xamarin app that does its own TLS. | Every such check in that game accepts any certificate, the same as every other pin the module turns off. A short-lived thread waits for Unity's runtime to start (under a second), makes the change and exits. |

## What no option here does

| Situation | Why | What to do |
|---|---|---|
| Nothing happens at all for one app, and it has no log | The root manager is hiding root from that app (APatch "Exclude", Magisk DenyList), which can also keep this module out of it. | Take the app off that list. The settings page marks such apps "excluded". |
| A login that opens in the browser | That traffic belongs to the browser, not the app. | Target the browser too. The settings page says so when the app can open web pages. |
| The app quits or shows "rooted device" before any traffic | That is root or tamper detection, not pinning. | A separate module (rootcheck-haters). |
| The server answers the app but not the proxy, with pinning off | Either the server wants a client certificate (the log says so), or it recognises the proxy by how it talks TLS. | Export the client certificate; for the second case change the proxy's TLS settings. |
| The body is unreadable although TLS is open | The app encrypts its payload itself. | That is a different problem (payload encryption), not pinning. |
| A pin in a Go app that was built with Go before 1.18, or whose function names were scrambled on purpose | The module finds Go's certificate code by those names and by how newer releases call it. | Not supported. The log names the library when it sees one. Turning on `trust_proxy_ca` helps when there is no pin. |
