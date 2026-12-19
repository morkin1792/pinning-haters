// pinning-haters Unity fixture: one UnityWebRequest per check, verdicts in logcat (tag Unity).
using System.Collections;
using UnityEngine;
using UnityEngine.Networking;

public class PinningCheck : MonoBehaviour
{
    const string Url = "https://example.org/";

    // C# pinning the way Unity's documentation shows it: compare the server's public key to a
    // constant. This constant matches no real key, so the check fails wherever it runs.
    class WrongKeyPin : CertificateHandler
    {
        const string Pinned = "3082010A0282010100DEADBEEF";
        protected override bool ValidateCertificate(byte[] certificateData)
        {
            var cert = new System.Security.Cryptography.X509Certificates.X509Certificate2(certificateData);
            return cert.GetPublicKeyString() == Pinned;
        }
    }

    [RuntimeInitializeOnLoadMethod(RuntimeInitializeLoadType.AfterSceneLoad)]
    static void Create() => new GameObject("PinningCheck").AddComponent<PinningCheck>();

    IEnumerator Start()
    {
        yield return Run("unity_system_trust", null);          // trust from the system CA folder only
        yield return Run("unity_cert_handler", new WrongKeyPin()); // C# pinning
    }

    static IEnumerator Run(string name, CertificateHandler handler)
    {
        using var req = UnityWebRequest.Get(Url);
        req.timeout = 25;
        if (handler != null) req.certificateHandler = handler;
        yield return req.SendWebRequest();
        if (req.result == UnityWebRequest.Result.Success)
            Debug.Log($"PH_UNITY {name} PASS: HTTP {req.responseCode}");
        else
            Debug.Log($"PH_UNITY {name} FAIL: {req.error}");
    }
}
