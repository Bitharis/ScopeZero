using System.Diagnostics;

namespace ScopeZero.App.Features.PortScan;

/// <summary>Spaces probe starts by a fixed delay or rate limit plus random jitter. Thread-safe.</summary>
internal sealed class ScanPacer
{
    private static readonly TimeSpan TimerResolution = TimeSpan.FromMilliseconds(20);
    private readonly Lock _gate = new();
    private readonly Stopwatch _clock = Stopwatch.StartNew();
    private readonly TimeSpan _interval;
    private readonly TimeSpan _jitter;
    private readonly TimeSpan _slack;
    private TimeSpan _next;

    public ScanPacer(TimeSpan delay, TimeSpan maxJitter, double maxRate = 0)
    {
        var rateInterval = maxRate > 0 ? TimeSpan.FromSeconds(Math.Min(1 / maxRate, 86_400)) : TimeSpan.Zero;
        _interval = delay > rateInterval ? delay : rateInterval;
        _jitter = maxJitter;

        // Timers fire roughly every 15 ms on Windows, so intervals below that are met on average by
        // allowing a short catch-up burst instead of sleeping before every probe.
        _slack = _interval < TimerResolution ? TimerResolution : TimeSpan.Zero;
    }

    /// <summary>Waits until the next probe may start.</summary>
    public Task WaitAsync(CancellationToken ct)
    {
        ct.ThrowIfCancellationRequested();
        if (_interval == TimeSpan.Zero && _jitter == TimeSpan.Zero)
        {
            return Task.CompletedTask;
        }

        TimeSpan wait;
        lock (_gate)
        {
            var now = _clock.Elapsed;
            if (_next < now - _slack)
            {
                _next = now - _slack;
            }

            wait = _next - now;
            _next += _interval + (_jitter * Random.Shared.NextDouble());
        }

        return wait >= TimeSpan.FromMilliseconds(1) ? Task.Delay(wait, ct) : Task.CompletedTask;
    }
}
