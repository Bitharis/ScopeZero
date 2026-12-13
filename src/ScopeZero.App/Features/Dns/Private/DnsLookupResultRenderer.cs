using System.Text;
using ScopeZero.App.Shell;

namespace ScopeZero.App.Features.Dns;

internal sealed class DnsLookupResultRenderer : IResultRenderer<DnsLookupResult>
{
    public string Render(DnsLookupResult result)
    {
        var sb = new StringBuilder($"Server: {result.Server}\n");
        if (result.Error is not null)
        {
            sb.AppendLine($"ERROR: {result.Error}");
        }

        foreach (var r in result.Records)
        {
            sb.AppendLine($"{r.Name,-35} {r.Ttl,6} {r.Type,-6} {r.Data}");
        }

        if (result.Records.Count == 0 && result.Error is null)
        {
            sb.AppendLine("No records.");
        }

        return sb.ToString();
    }
}
