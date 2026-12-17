using ScopeZero.App.Shell;
using ScopeZero.Core.Hosts;

namespace ScopeZero.App.Features.Tls;

/// <summary>Provides the interactive interface for inspecting TLS certificates.</summary>
public sealed class TlsView : FeatureView
{
    public TlsView(ITlsInspector inspector, IResultRenderer<TlsInspection> renderer, Action<Action>? dispatch = null) : base(dispatch)
    {
        var target = AddField("Host[:port]", "example.com:443");
        AddButton("Inspect", async ct =>
        {
            if (!HostTarget.TryParse(target.Text, 443, out var host, out var port))
            {
                SetOutput("Invalid target.");
                return;
            }

            SetOutput("Connecting...");
            var r = await inspector.InspectAsync(host, port, ct);
            SetOutput(renderer.Render(r));
        });
        Build();
    }

    /// <inheritdoc />
    public override string FeatureName => "TLS certificate";
}
