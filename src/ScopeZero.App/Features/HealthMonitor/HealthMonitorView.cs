using ScopeZero.App.Shell;

namespace ScopeZero.App.Features.HealthMonitor;

/// <summary>Provides the interactive interface for recurring endpoint health checks.</summary>
public sealed class HealthMonitorView : FeatureView
{
    public HealthMonitorView(IHealthChecker healthChecker, IResultRenderer<IReadOnlyList<HealthEndpoint>> renderer, Action<Action>? dispatch = null) : base(dispatch)
    {
        var urls = AddField("URLs (; sep)", "https://example.com");
        var interval = AddField("Interval (s)", "10");
        AddButton("Start", async ct =>
        {
            var endpoints = urls.Text.Split(';', StringSplitOptions.TrimEntries | StringSplitOptions.RemoveEmptyEntries)
                .Select(u => new HealthEndpoint(u)).ToList();
            _ = int.TryParse(interval.Text, out var seconds);
            await healthChecker.RunAsync(endpoints, TimeSpan.FromSeconds(Math.Max(seconds, 1)),
                () => SetOutput(renderer.Render(endpoints)), ct);
        });
        AddStopButton();
        Build();
    }

    /// <inheritdoc />
    public override string FeatureName => "Health monitor";
}
