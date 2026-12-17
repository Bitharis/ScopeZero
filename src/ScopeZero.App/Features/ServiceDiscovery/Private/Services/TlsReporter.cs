using System.Net.Security;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;

namespace ScopeZero.App.Features.ServiceDiscovery;

internal sealed class TlsReporter : ITlsReporter
{
    public void AddDetails(SslStream ssl, List<string> details)
    {
        ProbeDetails.Add(details, "TLS protocol", ssl.SslProtocol.ToString());
        if (ssl.RemoteCertificate is null)
        {
            details.Add("TLS certificate: unavailable");
            return;
        }

        try
        {
            using var certificate = X509CertificateLoader.LoadCertificate(ssl.RemoteCertificate.GetRawCertData());
            ProbeDetails.Add(details, "Certificate subject", certificate.Subject);
            ProbeDetails.Add(details, "Certificate issuer", certificate.Issuer);
            ProbeDetails.Add(details, "Certificate expires (UTC)", certificate.NotAfter.ToUniversalTime().ToString("u"));
        }
        catch (CryptographicException ex)
        {
            ProbeDetails.Add(details, "Certificate details unavailable", ex.Message);
        }
    }

    public string Describe(string mode, SslPolicyErrors errors) =>
        errors == SslPolicyErrors.None ? $"{mode}, certificate valid" : $"{mode}, certificate untrusted: {errors}";
}
