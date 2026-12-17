using System.Text;
using ScopeZero.App.Shell;
using ScopeZero.Plugins;

namespace ScopeZero.App.Features.Proxy;

/// <summary>Formats the complete details of one flow, optionally decoding bodies with a plugin decoder.</summary>
internal sealed class FlowDetailRenderer(Func<DecoderInput, string?>? decoder = null) : IResultRenderer<CapturedFlow>
{
    public string Render(CapturedFlow f)
    {
        var sb = new StringBuilder();
        sb.AppendLine($"#{f.Id}  {f.StartedAt:u}  {f.Duration.TotalMilliseconds:F0} ms");
        sb.AppendLine($"{f.Method} {f.Url}");
        if (f.Error is not null)
        {
            sb.AppendLine($"ERROR: {f.Error}");
        }

        foreach (var rule in f.AppliedRules)
        {
            sb.AppendLine($"RULE: {rule}");
        }

        sb.AppendLine().AppendLine("--- REQUEST HEADERS");
        AppendHeaders(sb, f.RequestHeaders);
        sb.AppendLine().AppendLine($"--- REQUEST BODY ({f.RequestBody.Length} bytes)");
        sb.AppendLine(FlowFormatter.BodyText(f.RequestHeaders, f.RequestBody, f.Url, isRequest: true, decoder));

        if (f.StatusCode is not null)
        {
            sb.AppendLine().AppendLine($"--- RESPONSE {f.StatusCode} {f.ReasonPhrase}");
            AppendHeaders(sb, f.ResponseHeaders);
            sb.AppendLine().AppendLine($"--- RESPONSE BODY ({f.ResponseBody.Length} bytes on the wire)");
            sb.AppendLine(FlowFormatter.BodyText(f.ResponseHeaders, f.ResponseBody, f.Url, isRequest: false, decoder));
        }

        return sb.ToString();
    }

    private static void AppendHeaders(StringBuilder sb, IEnumerable<KeyValuePair<string, string>> headers)
    {
        foreach (var (name, value) in headers)
        {
            sb.AppendLine($"{name}: {value}");
        }
    }
}
