using System.Text;
using ScopeZero.App.Shell;

namespace ScopeZero.App.Features.Proxy;

/// <summary>Formats flows as a compact list.</summary>
internal sealed class FlowListRenderer : IResultRenderer<IReadOnlyList<CapturedFlow>>
{
    public string Render(IReadOnlyList<CapturedFlow> flows)
    {
        var sb = new StringBuilder();
        sb.AppendLine($"{"#",4} {"TIME",-8} {"METHOD",-7} {"STATUS",-6} {"MS",6} {"SIZE",8}  URL   (* = rewrite rule or plugin applied)");
        foreach (var f in flows)
        {
            var status = f.StatusCode?.ToString() ?? (f.Error is null ? "..." : "ERR");
            sb.AppendLine($"{f.Id,4}{(f.AppliedRules.Count > 0 ? '*' : ' ')}{f.StartedAt:HH:mm:ss} {f.Method,-7} {status,-6} {f.Duration.TotalMilliseconds,6:F0} {f.ResponseBody.Length,8}  {f.Url}");
        }

        return sb.ToString();
    }
}
