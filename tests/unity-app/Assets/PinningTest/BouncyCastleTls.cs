// A TLS client written entirely in C# (BouncyCastle), the way some Unity HTTP plugins ship TLS. The
// handshake never reaches UnityTLS or the platform; the server certificate is checked here, against
// the same pin that matches nothing.
using System.Collections.Generic;
using System.Net.Sockets;
using System.Text;
using System.Threading.Tasks;
using Org.BouncyCastle.Tls;
using Org.BouncyCastle.Tls.Crypto;
using Org.BouncyCastle.Tls.Crypto.Impl.BC;
using Org.BouncyCastle.Security;

public static class BouncyCastleTls
{
    class PinnedClient : DefaultTlsClient
    {
        public PinnedClient() : base(new BcTlsCrypto(new SecureRandom())) { }

        public override TlsAuthentication GetAuthentication() => new PinnedAuthentication();

        protected override IList<ServerName> GetSniServerNames() =>
            new List<ServerName> { new ServerName(NameType.host_name, Encoding.ASCII.GetBytes(PinningCheck.Host)) };
    }

    class PinnedAuthentication : TlsAuthentication
    {
        public void NotifyServerCertificate(TlsServerCertificate serverCertificate)
        {
            var leaf = serverCertificate.Certificate.GetCertificateAt(0).GetEncoded();
            var cert = new System.Security.Cryptography.X509Certificates.X509Certificate2(leaf);
            if (cert.GetPublicKeyString() != PinningCheck.Pinned)
                throw new TlsFatalAlert(AlertDescription.bad_certificate);
        }

        public TlsCredentials GetClientCredentials(CertificateRequest certificateRequest) => null;
    }

    public static async Task<string> Get()
    {
        using var tcp = new TcpClient();
        await tcp.ConnectAsync(PinningCheck.Host, 443);
        var protocol = new TlsClientProtocol(tcp.GetStream());
        protocol.Connect(new PinnedClient());
        try { return await PinningCheck.StatusLine(protocol.Stream); }
        finally { protocol.Close(); }
    }
}
