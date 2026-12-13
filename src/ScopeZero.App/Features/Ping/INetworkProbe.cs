namespace ScopeZero.App.Features.Ping;

/// <summary>Runs ICMP ping and TTL-based traceroute probes.</summary>
public interface INetworkProbe
{
    /// <summary>Sends the requested number of ICMP echo probes.</summary>
    Task<IReadOnlyList<PingReply>> PingAsync(
        string host, int count, int timeoutMs, IProgress<PingReply>? progress = null, CancellationToken ct = default);

    /// <summary>Discovers route hops by sending ICMP probes with increasing TTL values.</summary>
    Task<IReadOnlyList<TraceHop>> TraceAsync(
        string host, int maxHops, int timeoutMs, IProgress<TraceHop>? progress = null, CancellationToken ct = default);
}
