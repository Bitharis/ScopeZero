using DnsClient;
using ScopeZero.App.Shell;

namespace ScopeZero.App.Features.Dns;

/// <summary>Provides the interactive interface for DNS lookups.</summary>
public sealed class DnsView : FeatureView
{
    public DnsView(IDnsLookup lookup, IResultRenderer<DnsLookupResult> renderer, Action<Action>? dispatch = null) : base(dispatch)
    {
        var name = AddField("Name / IP", "example.com");
        var type = AddField("Type", "A", 14);
        var server = AddField("DNS server", string.Empty);
        AddButton("Lookup", async ct =>
        {
            if (!Enum.TryParse<QueryType>(type.Text.Trim(), true, out var qt))
            {
                SetOutput($"Unknown type. Use: {string.Join(", ", lookup.SupportedTypes)}");
                return;
            }

            SetOutput("Querying...");
            var result = await lookup.QueryAsync(name.Text, qt, server.Text, ct);
            SetOutput(renderer.Render(result));
        });
        Build();
    }

    /// <inheritdoc />
    public override string FeatureName => "DNS lookup";
}
