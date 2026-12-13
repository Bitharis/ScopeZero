using ScopeZero.App.Shell;

namespace ScopeZero.App.Features.Ping;

/// <summary>Provides the interactive interface for ping and traceroute probes.</summary>
public sealed class PingView : FeatureView
{
    public PingView(INetworkProbe networkProbe, IResultRenderer<PingReply> pingRenderer, IResultRenderer<TraceHop> hopRenderer, Action<Action>? dispatch = null) : base(dispatch)
    {
        var host = AddField("Host", "example.com");
        AddButton("Ping", async ct =>
        {
            SetOutput(string.Empty);
            var progress = new Progress<PingReply>(r =>
                AppendOutput(pingRenderer.Render(r)));
            await networkProbe.PingAsync(host.Text.Trim(), 4, 2000, progress, ct);
        });
        AddButtonSameRow("Traceroute", async ct =>
        {
            SetOutput(string.Empty);
            var progress = new Progress<TraceHop>(h =>
                AppendOutput(hopRenderer.Render(h)));
            await networkProbe.TraceAsync(host.Text.Trim(), 30, 2000, progress, ct);
        });
        AddStopButton();
        Build();
    }

    /// <inheritdoc />
    public override string FeatureName => "Ping / traceroute";
}
