namespace ScopeZero.App.Features.HealthMonitor;

/// <summary>Represents the result of one health endpoint check.</summary>
public sealed record HealthCheckResult(DateTime At, bool Healthy, int? StatusCode, TimeSpan Elapsed, string? Error);

/// <summary>Tracks health-check history for an HTTP endpoint.</summary>
public sealed class HealthEndpoint(string url, int expectedStatus = 0)
{
    private const int HistoryLimit = 100;
    private readonly List<HealthCheckResult> _history = [];

    /// <summary>Gets the endpoint URL.</summary>
    public string Url { get; } = url;

    /// <summary>0 means any 2xx/3xx is healthy.</summary>
    public int ExpectedStatus { get; } = expectedStatus;

    /// <summary>Gets a snapshot of recent health-check results.</summary>
    public IReadOnlyList<HealthCheckResult> History
    {
        get { lock (_history) { return [.. _history]; } }
    }

    /// <summary>Gets the most recent result, if any.</summary>
    public HealthCheckResult? Last
    {
        get { lock (_history) { return _history.Count > 0 ? _history[^1] : null; } }
    }

    /// <summary>Records a result while retaining a bounded history.</summary>
    public void Record(HealthCheckResult result)
    {
        lock (_history)
        {
            _history.Add(result);
            if (_history.Count > HistoryLimit)
            {
                _history.RemoveAt(0);
            }
        }
    }

    /// <summary>Gets the percentage of retained checks that were healthy.</summary>
    public double UptimePercent
    {
        get
        {
            var h = History;
            return h.Count == 0 ? 0 : h.Count(r => r.Healthy) * 100.0 / h.Count;
        }
    }
}
