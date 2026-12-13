using ScopeZero.App.Shell;

namespace ScopeZero.App.Features.Ping;

internal sealed class TraceHopRenderer : IResultRenderer<TraceHop>
{
    public string Render(TraceHop h) => $"{h.Ttl,2}  {(h.Address?.ToString() ?? "*"),-40} {h.Status} {h.RoundTripMs} ms\n";
}
