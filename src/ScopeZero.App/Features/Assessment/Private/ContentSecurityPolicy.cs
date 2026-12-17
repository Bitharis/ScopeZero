namespace ScopeZero.App.Features.Assessment;

/// <summary>Directives of a Content-Security-Policy header, keyed case-insensitively by directive name.</summary>
internal sealed record ContentSecurityPolicy(string Raw, IReadOnlyDictionary<string, IReadOnlyList<string>> Directives)
{
    /// <summary>Sources that apply to scripts: script-src, falling back to default-src, or null when neither is set.</summary>
    internal IReadOnlyList<string>? ScriptSources =>
        Directives.GetValueOrDefault("script-src") ?? Directives.GetValueOrDefault("default-src");

    internal IReadOnlyList<string>? ScriptElementSources =>
        Directives.GetValueOrDefault("script-src-elem") ?? ScriptSources;

    internal IReadOnlyList<string>? ScriptAttributeSources =>
        Directives.GetValueOrDefault("script-src-attr") ?? ScriptSources;

    internal bool Has(string directive) => Directives.ContainsKey(directive);

    /// <summary>Parses the policies from all enforcing CSP header values.</summary>
    internal static IReadOnlyList<ContentSecurityPolicy> Parse(IEnumerable<string> headers)
    {
        var policies = new List<ContentSecurityPolicy>();
        foreach (var header in headers)
        {
            foreach (var policy in header.Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries))
            {
                var directives = new Dictionary<string, IReadOnlyList<string>>(StringComparer.OrdinalIgnoreCase);
                foreach (var directive in policy.Split(';', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries))
                {
                    var tokens = directive.Split([' ', '\t'], StringSplitOptions.RemoveEmptyEntries);

                    // Per CSP3 only the first occurrence of a directive is used.
                    directives.TryAdd(tokens[0], tokens[1..]);
                }

                policies.Add(new ContentSecurityPolicy(policy, directives));
            }
        }

        return policies;
    }
}
