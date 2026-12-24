namespace ScopeZero.App.Features.PortScan;

/// <summary>Controls how a port scan is timed and ordered.</summary>
/// <param name="Timing">Timeouts, parallelism, retries and pacing.</param>
/// <param name="RandomizeOrder">Probes ports in random order instead of ascending order.</param>
public sealed record PortScanOptions(TimingProfile Timing, bool RandomizeOrder = true)
{
    /// <summary>Normal timing with randomized port order.</summary>
    public static PortScanOptions Default { get; } = new(TimingProfile.Normal);
}
