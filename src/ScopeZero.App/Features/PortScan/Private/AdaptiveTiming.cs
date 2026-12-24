using System.Diagnostics;

namespace ScopeZero.App.Features.PortScan;

/// <summary>
/// Nmap-style congestion control for a single scan: an RFC 6298 round-trip estimate sets the probe timeout,
/// a congestion window sets the number of probes in flight, and retries are limited to what has been needed.
/// Not thread-safe; used only by the scan's scheduling loop.
/// </summary>
internal sealed class AdaptiveTiming
{
    private readonly TimingProfile _profile;
    private readonly Func<TimeSpan> _clock;
    private double? _srtt;
    private double _rttvar;
    private double _window;
    private double _threshold;
    private TimeSpan? _lastDrop;
    private int _maxAnsweredAttempt;

    public AdaptiveTiming(TimingProfile profile, Func<TimeSpan>? clock = null)
    {
        _profile = profile;
        _window = Math.Clamp(profile.InitialParallelism, 1, profile.MaxParallelism);
        _threshold = profile.MaxParallelism;
        var stopwatch = Stopwatch.StartNew();
        _clock = clock ?? (() => stopwatch.Elapsed);
    }

    /// <summary>Gets the current per-attempt timeout.</summary>
    public TimeSpan Timeout
    {
        get
        {
            var timeout = _srtt is { } srtt ? TimeSpan.FromMilliseconds(srtt + (4 * _rttvar)) : _profile.InitialTimeout;
            return timeout < _profile.MinTimeout ? _profile.MinTimeout
                : timeout > _profile.MaxTimeout ? _profile.MaxTimeout
                : timeout;
        }
    }

    /// <summary>Gets how many probes may be in flight.</summary>
    public int Window => (int)Math.Clamp(Math.Floor(_window), 1, _profile.MaxParallelism);

    /// <summary>
    /// Gets how many times an unanswered probe is resent: one more than the most retries that have ever been
    /// needed to get an answer, capped by the profile.
    /// </summary>
    public int AllowedRetries => Math.Min(_profile.MaxRetries, _maxAnsweredAttempt + 1);

    /// <summary>Records an answer to the given zero-based attempt after <paramref name="rtt"/>.</summary>
    public void OnReply(TimeSpan rtt, int attempt)
    {
        var sample = rtt.TotalMilliseconds;
        if (_srtt is { } srtt)
        {
            _rttvar = (0.75 * _rttvar) + (0.25 * Math.Abs(srtt - sample));
            _srtt = (0.875 * srtt) + (0.125 * sample);
        }
        else
        {
            _srtt = sample;
            _rttvar = sample / 2;
        }

        _maxAnsweredAttempt = Math.Max(_maxAnsweredAttempt, attempt);
        if (attempt > 0)
        {
            // A retry was answered, so an earlier probe or its reply was lost: back off.
            OnDrop();
            return;
        }

        _window = Math.Min(_window + (_window < _threshold ? 1 : 1 / _window), _profile.MaxParallelism);
    }

    private void OnDrop()
    {
        var now = _clock();
        if (now - _lastDrop < Timeout)
        {
            return;
        }

        _lastDrop = now;
        _threshold = Math.Max(_window / 2, 1);
        _window = _threshold;
    }
}
