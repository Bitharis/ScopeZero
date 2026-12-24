using ScopeZero.App.Shell;

namespace ScopeZero.App.Features.PortScan;

internal sealed class PortResultRenderer : IResultRenderer<PortResult>
{
    public string Render(PortResult result) =>
        $"{result.Port,5}/tcp {result.State.ToString().ToLowerInvariant()} ({result.Elapsed.TotalMilliseconds:F0} ms)\n";
}
