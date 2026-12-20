namespace ScopeZero.App.Features.PortScan;

/// <summary>
/// Timing limits for a scan, modeled on Nmap's -T0 to -T5 templates. Timeouts and parallelism adapt
/// within these limits to the round-trip times and packet loss observed during the scan.
/// </summary>
/// <param name="Name">Display name such as "T3 normal".</param>
/// <param name="InitialTimeout">Probe timeout used until round-trip times have been measured.</param>
/// <param name="MinTimeout">Lower bound for the adaptive probe timeout.</param>
/// <param name="MaxTimeout">Upper bound for the adaptive probe timeout.</param>
/// <param name="InitialParallelism">Number of probes in flight when the scan starts.</param>
/// <param name="MaxParallelism">Upper bound for probes in flight (1-1000).</param>
/// <param name="MaxRetries">Upper bound for retransmissions of an unanswered probe.</param>
/// <param name="ScanDelay">Minimum time between probe starts.</param>
/// <param name="MaxJitter">Random extra delay of up to this amount added after each probe start.</param>
/// <param name="MaxRate">Maximum probe starts per second, or 0 for no limit.</param>
public sealed record TimingProfile(
    string Name,
    TimeSpan InitialTimeout,
    TimeSpan MinTimeout,
    TimeSpan MaxTimeout,
    int InitialParallelism,
    int MaxParallelism,
    int MaxRetries,
    TimeSpan ScanDelay,
    TimeSpan MaxJitter = default,
    double MaxRate = 0)
{
    /// <summary>Upper bound accepted for <see cref="MaxParallelism"/>.</summary>
    public const int ParallelismLimit = 1000;

    /// <summary>Upper bound accepted for <see cref="MaxRetries"/>.</summary>
    public const int RetryLimit = 50;

    /// <summary>T0: one probe at a time, five minutes apart.</summary>
    public static TimingProfile Paranoid { get; } = new("T0 paranoid",
        TimeSpan.FromSeconds(10), TimeSpan.FromMilliseconds(100), TimeSpan.FromSeconds(10), 1, 1, 10, TimeSpan.FromMinutes(5));

    /// <summary>T1: one probe at a time, 15 seconds apart.</summary>
    public static TimingProfile Sneaky { get; } = new("T1 sneaky",
        TimeSpan.FromSeconds(10), TimeSpan.FromMilliseconds(100), TimeSpan.FromSeconds(10), 1, 1, 10, TimeSpan.FromSeconds(15));

    /// <summary>T2: one probe at a time, 400 ms apart.</summary>
    public static TimingProfile Polite { get; } = new("T2 polite",
        TimeSpan.FromSeconds(1), TimeSpan.FromMilliseconds(100), TimeSpan.FromSeconds(10), 1, 1, 10, TimeSpan.FromMilliseconds(400));

    /// <summary>T3: adaptive parallelism without delays.</summary>
    public static TimingProfile Normal { get; } = new("T3 normal",
        TimeSpan.FromSeconds(1), TimeSpan.FromMilliseconds(100), TimeSpan.FromSeconds(10), 10, 200, 10, TimeSpan.Zero);

    /// <summary>T4: shorter timeouts and fewer retries for fast, reliable networks.</summary>
    public static TimingProfile Aggressive { get; } = new("T4 aggressive",
        TimeSpan.FromMilliseconds(500), TimeSpan.FromMilliseconds(100), TimeSpan.FromMilliseconds(1250), 10, 500, 6, TimeSpan.Zero);

    /// <summary>T5: very short timeouts; may miss ports on slow or lossy networks.</summary>
    public static TimingProfile Insane { get; } = new("T5 insane",
        TimeSpan.FromMilliseconds(250), TimeSpan.FromMilliseconds(50), TimeSpan.FromMilliseconds(300), 10, 1000, 2, TimeSpan.Zero);

    /// <summary>The presets from T0 to T5.</summary>
    public static IReadOnlyList<TimingProfile> Presets { get; } = [Paranoid, Sneaky, Polite, Normal, Aggressive, Insane];

    /// <summary>Parses "T0"-"T5", "0"-"5" or a preset name such as "aggressive".</summary>
    public static TimingProfile Parse(string text)
    {
        var value = text.Trim();
        if (value.StartsWith('T') || value.StartsWith('t'))
        {
            value = value[1..];
        }

        if (int.TryParse(value, out var level) && level is >= 0 and <= 5)
        {
            return Presets[level];
        }

        return Presets.FirstOrDefault(p => p.Name.EndsWith(" " + text.Trim(), StringComparison.OrdinalIgnoreCase))
            ?? throw new FormatException($"Unknown timing '{text}'. Use T0-T5 or paranoid, sneaky, polite, normal, aggressive, insane.");
    }

    /// <summary>Throws when a limit is outside its supported range or the bounds are inconsistent.</summary>
    public void Validate()
    {
        if (MinTimeout <= TimeSpan.Zero || MinTimeout > MaxTimeout || MaxTimeout > TimeSpan.FromMinutes(1))
        {
            throw new ArgumentOutOfRangeException(nameof(MaxTimeout), "Timeouts must satisfy 0 < min <= max <= 60 s.");
        }

        if (InitialTimeout <= TimeSpan.Zero)
        {
            throw new ArgumentOutOfRangeException(nameof(InitialTimeout));
        }

        if (MaxParallelism is < 1 or > ParallelismLimit || InitialParallelism < 1)
        {
            throw new ArgumentOutOfRangeException(nameof(MaxParallelism), $"Parallelism must be between 1 and {ParallelismLimit}.");
        }

        if (MaxRetries is < 0 or > RetryLimit)
        {
            throw new ArgumentOutOfRangeException(nameof(MaxRetries), $"Retries must be between 0 and {RetryLimit}.");
        }

        if (ScanDelay < TimeSpan.Zero || MaxJitter < TimeSpan.Zero || MaxRate < 0 || double.IsNaN(MaxRate))
        {
            throw new ArgumentOutOfRangeException(nameof(ScanDelay), "Delays and rate must not be negative.");
        }
    }
}
