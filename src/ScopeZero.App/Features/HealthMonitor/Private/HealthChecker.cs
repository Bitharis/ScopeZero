using System.Diagnostics;

namespace ScopeZero.App.Features.HealthMonitor;

/// <summary>Executes single and recurring HTTP health checks.</summary>
internal sealed class HealthChecker : IHealthChecker
{
    private static readonly HttpClient Client = new(new SocketsHttpHandler { AllowAutoRedirect = false })
    {
        Timeout = TimeSpan.FromSeconds(10),
    };

    /// <summary>Checks an endpoint once.</summary>
    public async Task<HealthCheckResult> CheckAsync(HealthEndpoint endpoint, CancellationToken ct = default)
    {
        var sw = Stopwatch.StartNew();
        try
        {
            using var response = await Client.GetAsync(endpoint.Url, HttpCompletionOption.ResponseHeadersRead, ct)
                .ConfigureAwait(false);
            var code = (int)response.StatusCode;
            var healthy = endpoint.ExpectedStatus == 0 ? code is >= 200 and < 400 : code == endpoint.ExpectedStatus;
            return new HealthCheckResult(DateTime.Now, healthy, code, sw.Elapsed, healthy ? null : $"HTTP {code}");
        }
        catch (OperationCanceledException) when (ct.IsCancellationRequested)
        {
            throw;
        }
        catch (Exception ex) when (ex is HttpRequestException or TaskCanceledException or InvalidOperationException)
        {
            var error = ex is TaskCanceledException ? "Timed out" : ex.InnerException?.Message ?? ex.Message;
            return new HealthCheckResult(DateTime.Now, false, null, sw.Elapsed, error);
        }
    }

    /// <summary>Repeatedly checks endpoints until cancellation is requested.</summary>
    public async Task RunAsync(
        IReadOnlyList<HealthEndpoint> endpoints, TimeSpan interval, Action onUpdate, CancellationToken ct)
    {
        using var timer = new PeriodicTimer(interval);
        do
        {
            await Task.WhenAll(endpoints.Select(async e => e.Record(await CheckAsync(e, ct).ConfigureAwait(false))))
                .ConfigureAwait(false);
            onUpdate();
        }
        while (await timer.WaitForNextTickAsync(ct).ConfigureAwait(false));
    }
}
