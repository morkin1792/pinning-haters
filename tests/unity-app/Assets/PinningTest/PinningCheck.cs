// pinning-haters Unity fixture. Each check is one HTTPS request; verdicts go to logcat (tag Unity) as
// "PH_UNITY <check> PASS|FAIL: <detail>", then "PH_UNITY done". Every pin below matches no real key,
// so a pinned check fails wherever it runs unless something turns the pin off.
//
// The host is example.org unless the launch intent carries another one:
//   adb shell am start -n dev.pinninghaters.unityapp/com.unity3d.player.UnityPlayerGameActivity --es host <name>
using System;
using System.Collections;
using System.Collections.Generic;
using System.IO;
using System.Net;
using System.Net.Http;
using System.Net.Security;
using System.Net.Sockets;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Threading.Tasks;
using UnityEngine;
using UnityEngine.Networking;

public class PinningCheck : MonoBehaviour
{
    // The public key the pinned checks accept: none in the world has it.
    public const string Pinned = "3082010A0282010100DEADBEEF";
    const int TimeoutSeconds = 25;

    static string host = "example.org";
    static string Url => "https://" + host + "/";

    static bool PinMatches(X509Certificate cert) => cert != null && cert.GetPublicKeyString() == Pinned;

    // UnityWebRequest pinning the way Unity's documentation shows it.
    class WrongKeyPin : CertificateHandler
    {
        protected override bool ValidateCertificate(byte[] certificateData) =>
            PinMatches(new X509Certificate2(certificateData));
    }

    [RuntimeInitializeOnLoadMethod(RuntimeInitializeLoadType.AfterSceneLoad)]
    static void Create() => new GameObject("PinningCheck").AddComponent<PinningCheck>();

    static string HostFromIntent()
    {
        try
        {
            using var player = new AndroidJavaClass("com.unity3d.player.UnityPlayer");
            using var activity = player.GetStatic<AndroidJavaObject>("currentActivity");
            using var intent = activity.Call<AndroidJavaObject>("getIntent");
            var h = intent.Call<string>("getStringExtra", "host");
            if (!string.IsNullOrEmpty(h)) return h;
        }
        catch (Exception) { }
        return "example.org";
    }

    IEnumerator Start()
    {
        host = HostFromIntent();
        Debug.Log($"PH_UNITY fixture v2 host={host}");
        // UnityWebRequest: libunity's curl over UnityTLS.
        yield return Web("unity_system_trust", null);
        yield return Web("unity_cert_handler", new WrongKeyPin());
        // .NET's own stack: Mono's class library over UnityTLS.
        yield return Run("dotnet_system_trust", () => HttpClientGet(false));
        yield return Run("dotnet_callback", () => HttpClientGet(true));
        yield return Run("dotnet_sslstream", SslStreamGet);
        yield return Run("dotnet_servicepoint", ServicePointGet);  // last: sets a process-wide callback
        // TLS written in C#: BouncyCastle, as some HTTP plugins ship it. Not reached by the module yet.
        yield return Run("csharp_tls_bouncycastle", BouncyCastleTls.Get);
        Debug.Log("PH_UNITY done");
    }

    static IEnumerator Web(string name, CertificateHandler handler)
    {
        using var req = UnityWebRequest.Get(Url);
        req.timeout = TimeoutSeconds;
        if (handler != null) req.certificateHandler = handler;
        yield return req.SendWebRequest();
        Debug.Log(req.result == UnityWebRequest.Result.Success
            ? $"PH_UNITY {name} PASS: HTTP {req.responseCode}"
            : $"PH_UNITY {name} FAIL: {req.error}");
    }

    static IEnumerator Run(string name, Func<Task<string>> check)
    {
        var task = Task.Run(check);
        var deadline = Time.realtimeSinceStartup + TimeoutSeconds + 5;
        while (!task.IsCompleted && Time.realtimeSinceStartup < deadline) yield return null;
        if (!task.IsCompleted)
            Debug.Log($"PH_UNITY {name} FAIL: no answer after {TimeoutSeconds + 5}s");
        else if (task.Status == TaskStatus.RanToCompletion)
            Debug.Log($"PH_UNITY {name} PASS: {task.Result}");
        else
            Debug.Log($"PH_UNITY {name} FAIL: {task.Exception?.GetBaseException().Message}");
    }

    static async Task<string> HttpClientGet(bool pin)
    {
        var handler = new HttpClientHandler();
        if (pin) handler.ServerCertificateCustomValidationCallback = (message, cert, chain, errors) => PinMatches(cert);
        using var client = new HttpClient(handler) { Timeout = TimeSpan.FromSeconds(TimeoutSeconds) };
        using var response = await client.GetAsync(Url);
        return $"HTTP {(int)response.StatusCode}";
    }

    static async Task<string> SslStreamGet()
    {
        using var tcp = new TcpClient();
        await tcp.ConnectAsync(host, 443);
        using var ssl = new SslStream(tcp.GetStream(), false, (sender, cert, chain, errors) => PinMatches(cert));
        await ssl.AuthenticateAsClientAsync(host);
        return await StatusLine(ssl);
    }

    static async Task<string> ServicePointGet()
    {
        ServicePointManager.ServerCertificateValidationCallback = (sender, cert, chain, errors) => PinMatches(cert);
        try
        {
            var request = (HttpWebRequest)WebRequest.Create(Url);
            request.Timeout = TimeoutSeconds * 1000;
            using var response = (HttpWebResponse)await request.GetResponseAsync();
            return $"HTTP {(int)response.StatusCode}";
        }
        finally
        {
            ServicePointManager.ServerCertificateValidationCallback = null;
        }
    }

    // Sends a minimal GET and returns the response's status line.
    internal static async Task<string> StatusLine(Stream stream)
    {
        var request = Encoding.ASCII.GetBytes($"GET / HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n");
        await stream.WriteAsync(request, 0, request.Length);
        using var reader = new StreamReader(stream, Encoding.ASCII);
        return await reader.ReadLineAsync();
    }

    internal static string Host => host;
}
