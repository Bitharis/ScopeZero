using ScopeZero.App.Shell;

namespace ScopeZero.App.Features.SystemMonitor;

/// <summary>Provides the interactive interface for process monitoring.</summary>
public sealed class SystemMonitorView : FeatureView
{
    public SystemMonitorView(IProcessSampler sampler, IResultRenderer<SystemSnapshot> renderer, Action<Action>? dispatch = null) : base(dispatch)
    {
        var sort = AddField("Sort (cpu/mem)", "cpu");
        AddButton("Start", async ct =>
        {
            using var timer = new PeriodicTimer(TimeSpan.FromSeconds(2));
            do
            {
                var snapshot = sampler.Sample();
                var byMemory = sort.Text.Trim().StartsWith('m');
                var ordered = byMemory
                    ? snapshot.Processes.OrderByDescending(p => p.WorkingSetBytes)
                    : snapshot.Processes.OrderByDescending(p => p.CpuPercent);
                SetOutput(renderer.Render(snapshot with { Processes = [.. ordered] }));
            }
            while (await timer.WaitForNextTickAsync(ct));
        });
        AddStopButton();
        Build();
    }

    /// <inheritdoc />
    public override string FeatureName => "Processes";
}
