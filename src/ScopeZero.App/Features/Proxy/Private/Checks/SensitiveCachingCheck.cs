using ScopeZero.Core.Security;

namespace ScopeZero.App.Features.Proxy;

/// <summary>Flags authenticated API or page responses that shared caches are allowed to store.</summary>
internal sealed class SensitiveCachingCheck : IFlowCheck
{
    private static readonly string[] DynamicTypes = ["json", "html", "xml", "text/plain"];

    /// <inheritdoc />
    public IEnumerable<SecurityFinding> Inspect(FlowScanContext context)
    {
        var flow = context.Flow;
        var credential = context.RequestHeader("Authorization") is not null ? "Authorization"
            : context.RequestHeader("Cookie") is not null ? "Cookie"
            : null;
        if (credential is null || flow.StatusCode is not (>= 200 and < 300) || flow.ResponseBody.Length == 0 ||
            !context.ResponseContentTypeContains(DynamicTypes))
        {
            yield break;
        }

        var values = flow.ResponseHeaders
            .Where(h => h.Key.Equals("Cache-Control", StringComparison.OrdinalIgnoreCase))
            .Select(h => h.Value)
            .ToList();
        var cacheControl = values.Count == 0 ? null : string.Join(", ", values);
        if (cacheControl is null || !PreventsSharedStorage(cacheControl))
        {
            yield return new SecurityFinding("cache:authenticated", FindingSeverity.Low,
                "Authenticated response may be stored by shared caches",
                $"Request sent a {credential} header; response Cache-Control: {cacheControl ?? "missing"}. Use 'private' or 'no-store'.");
        }
    }

    // Only no-store or an unqualified private keeps the body out of shared caches; private="field" still allows storing it.
    private static bool PreventsSharedStorage(string cacheControl) =>
        Directives(cacheControl).Any(d =>
            d.Name.Equals("no-store", StringComparison.OrdinalIgnoreCase) ||
            (d.Name.Equals("private", StringComparison.OrdinalIgnoreCase) && d.Value is null));

    private static IEnumerable<(string Name, string? Value)> Directives(string cacheControl)
    {
        var start = 0;
        var quoted = false;
        for (var i = 0; i <= cacheControl.Length; i++)
        {
            if (i < cacheControl.Length && cacheControl[i] == '"')
            {
                quoted = !quoted;
            }
            else if (i == cacheControl.Length || (cacheControl[i] == ',' && !quoted))
            {
                var parts = cacheControl[start..i].Split('=', 2, StringSplitOptions.TrimEntries);
                if (parts[0].Length > 0)
                {
                    yield return (parts[0], parts.Length == 2 ? parts[1] : null);
                }

                start = i + 1;
            }
        }
    }
}
