namespace ScopeZero.App.Features.HealthMonitor;

/// <summary>Executes single and recurring HTTP health checks.</summary>
public interface IHealthChecker
{
    /// <summary>Checks an endpoint once.</summary>
    Task<HealthCheckResult> CheckAsync(HealthEndpoint endpoint, CancellationToken ct = default);

    /// <summary>Repeatedly checks endpoints until cancellation is requested.</summary>
    Task RunAsync(IReadOnlyList<HealthEndpoint> endpoints, TimeSpan interval, Action onUpdate, CancellationToken ct);
}
