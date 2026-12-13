using System.Text;
using ScopeZero.App.Shell;

namespace ScopeZero.App.Features.Tls;

internal sealed class TlsInspectionRenderer : IResultRenderer<TlsInspection>
{
    public string Render(TlsInspection r)
    {
        var sb = new StringBuilder();
        if (r.Error is not null)
        {
            sb.AppendLine($"ERROR: {r.Error}");
        }
        else
        {
            sb.AppendLine($"Protocol: {r.Protocol}   Cipher: {r.CipherSuite}");
        }

        foreach (var e in r.PolicyErrors)
        {
            sb.AppendLine($"WARNING: {e}");
        }

        for (var i = 0; i < r.Chain.Count; i++)
        {
            var c = r.Chain[i];
            var days = c.DaysUntilExpiry(DateTime.UtcNow);
            sb.AppendLine().AppendLine($"[{i}] {c.Subject}")
                .AppendLine($"    Issuer:  {c.Issuer}")
                .AppendLine($"    Valid:   {c.NotBefore:u} -> {c.NotAfter:u} ({(days < 0 ? "EXPIRED" : days + " days left")})")
                .AppendLine($"    SHA1:    {c.Thumbprint}   Sig: {c.SignatureAlgorithm}");
            if (c.SubjectAltNames.Count > 0)
            {
                sb.AppendLine($"    SANs:    {string.Join(", ", c.SubjectAltNames)}");
            }
        }

        return sb.ToString();
    }
}
