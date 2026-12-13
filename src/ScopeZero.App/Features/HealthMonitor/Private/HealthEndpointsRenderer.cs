using System.Text;
using ScopeZero.App.Shell;

namespace ScopeZero.App.Features.HealthMonitor;

internal sealed class HealthEndpointsRenderer : IResultRenderer<IReadOnlyList<HealthEndpoint>>
{
    public string Render(IReadOnlyList<HealthEndpoint> endpoints)
    {
        var sb = new StringBuilder();
        foreach (var e in endpoints)
        {
            var last = e.Last;
            var state = last is null ? "..." : last.Healthy ? "UP  " : "DOWN";
            sb.AppendLine($"{state} {e.UptimePercent,5:F0}%  {last?.Elapsed.TotalMilliseconds ?? 0,6:F0} ms  {last?.Error ?? last?.StatusCode.ToString()}  {e.Url}");
        }

        return sb.ToString();
    }
}
