namespace ScopeZero.App.Features.PortScan;

/// <summary>The state of a scanned TCP port.</summary>
public enum PortState
{
    /// <summary>The connection was accepted.</summary>
    Open,

    /// <summary>The host answered with a reset; nothing is listening.</summary>
    Closed,

    /// <summary>No answer after all attempts, or an ICMP unreachable reply; a firewall is likely dropping probes.</summary>
    Filtered,

    /// <summary>Too many simultaneous connections or insufficient resources to open a new socket.</summary>
    ResourceExhaustion,
}
