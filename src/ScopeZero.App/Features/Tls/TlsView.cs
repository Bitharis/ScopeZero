using ScopeZero.App.Shell;
using ScopeZero.Core.Hosts;

namespace ScopeZero.App.Features.Tls;

/// <summary>Provides the interactive interface for inspecting TLS certificates and auditing TLS configuration.</summary>
public sealed class TlsView : FeatureView
{
    public TlsView(ITlsInspector inspector, ITlsConfigurationAuditor auditor, IResultRenderer<TlsInspection> renderer,
        IResultRenderer<TlsAuditResult> auditRenderer, Action<Action>? dispatch = null) : base(dispatch)
    {
        var target = AddField("Host[:port]", "example.com:443");

        bool TryTarget(out string host, out int port)
        {
            if (HostTarget.TryParse(target.Text, 443, out host, out port))
            {
                return true;
            }

            SetOutput("Invalid target.");
            return false;
        }

        AddButton("Inspect", async ct =>
        {
            if (!TryTarget(out var host, out var port))
            {
                return;
            }

            SetOutput("Connecting...");
            var r = await inspector.InspectAsync(host, port, ct);
            SetOutput(renderer.Render(r));
        });
        AddButtonSameRow("Audit configuration", async ct =>
        {
            if (!TryTarget(out var host, out var port))
            {
                return;
            }

            SetOutput("Auditing: one handshake per TLS version...");
            var result = await auditor.AuditAsync(host, port, ct);
            SetOutput(auditRenderer.Render(result));
        });
        Build();
    }

    /// <inheritdoc />
    public override string FeatureName => "TLS certificate";
}
