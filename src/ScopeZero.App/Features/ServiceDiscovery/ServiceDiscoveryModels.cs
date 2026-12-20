namespace ScopeZero.App.Features.ServiceDiscovery;

/// <summary>A service identified on a port, or an open TCP port whose service is unknown.</summary>
public sealed record ServiceResult(int Port, string Transport, string Description, IReadOnlyList<string>? Details = null);

/// <summary>Counts the conclusive results of a discovery run.</summary>
public sealed record ServiceSummary(int TcpOpen, int UdpIdentified);

/// <summary>Controls the pacing and ordering of a discovery run.</summary>
/// <param name="Parallelism">Ports probed at the same time (1-1000).</param>
/// <param name="ScanDelay">Minimum time between starting probes of successive ports.</param>
/// <param name="MaxJitter">Random extra delay of up to this amount added between ports.</param>
/// <param name="RandomizeOrder">Probes ports in random order instead of ascending order.</param>
public sealed record DiscoveryOptions(
    int Parallelism = DiscoveryOptions.DefaultParallelism,
    TimeSpan ScanDelay = default,
    TimeSpan MaxJitter = default,
    bool RandomizeOrder = true)
{
    /// <summary>Default number of ports probed at the same time.</summary>
    public const int DefaultParallelism = 64;

    /// <summary>Default options: 64 ports in parallel, no delay, random order.</summary>
    public static DiscoveryOptions Default { get; } = new();
}
