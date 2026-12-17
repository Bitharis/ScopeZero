using System.Text;
using ScopeZero.App.Shell;

namespace ScopeZero.App.Features.Tls;

/// <summary>Formats a TLS configuration audit.</summary>
internal sealed class TlsAuditResultRenderer : IResultRenderer<TlsAuditResult>
{
    public string Render(TlsAuditResult result)
    {
        var sb = new StringBuilder();
        sb.AppendLine($"TLS configuration audit: {result.Host}:{result.Port}");
        if (result.Inspection.Error is not null)
        {
            sb.AppendLine($"ERROR: {result.Inspection.Error}");
            if (result.Protocols.Count == 0)
            {
                return sb.ToString();
            }
        }

        sb.AppendLine().AppendLine("--- PROTOCOL VERSIONS");
        foreach (var probe in result.Protocols)
        {
            sb.AppendLine(probe.Accepted ? $"{probe.Protocol,-8} accepted   {probe.CipherSuite}"
                : probe.Inconclusive ? $"{probe.Protocol,-8} unknown    {probe.Error}"
                : $"{probe.Protocol,-8} rejected   {probe.Error}");
        }

        sb.AppendLine("(\"rejected\" can also mean this machine's TLS library does not offer that version.)");

        if (result.Inspection.Chain.Count > 0)
        {
            var leaf = result.Inspection.Chain[0];
            sb.AppendLine().AppendLine("--- CERTIFICATE");
            sb.AppendLine($"Key:       {leaf.KeyAlgorithm} {leaf.KeySize} bits");
            sb.AppendLine($"Signature: {leaf.SignatureAlgorithm}");
        }

        sb.AppendLine().AppendLine($"--- FINDINGS ({result.Findings.Count})");
        if (result.Findings.Count == 0)
        {
            sb.AppendLine("No configuration weaknesses detected.");
        }

        SecurityFindingFormatter.Append(sb, result.Findings);
        sb.AppendLine().AppendLine("Only the cipher suite the server chose for each version is shown; this is not a full cipher enumeration.");
        return sb.ToString();
    }
}
