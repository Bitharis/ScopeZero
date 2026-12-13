using System.Text;
using ScopeZero.App.Shell;

namespace ScopeZero.App.Features.Http;

internal sealed class HttpProbeResultRenderer : IResultRenderer<HttpProbeResult>
{
    public string Render(HttpProbeResult r)
    {
        var sb = new StringBuilder();
        foreach (var hop in r.Hops)
        {
            sb.AppendLine($"{hop.StatusCode} {hop.ReasonPhrase,-20} {hop.TimeToHeaders.TotalMilliseconds,7:F0} ms  HTTP/{hop.ProtocolVersion}  {hop.Url}");
        }

        if (r.Error is not null)
        {
            sb.AppendLine($"ERROR: {r.Error}");
        }

        if (r.Final?.StatusCode is 403 or 429)
        {
            sb.AppendLine("The website refused or limited this request. It may require a browser, a login, or a security check.");
            sb.AppendLine("Compare the request using the intercepting proxy, or contact the website owner.");
            sb.AppendLine();
        }

        sb.AppendLine($"Total: {r.Total.TotalMilliseconds:F0} ms").AppendLine();
        foreach (var (name, value) in r.Headers)
        {
            sb.AppendLine($"{name}: {value}");
        }

        sb.AppendLine().Append(r.Body);
        if (r.BodyTruncated)
        {
            sb.AppendLine().Append("[body truncated]");
        }

        return sb.ToString();
    }
}
