using System.Text.RegularExpressions;
using ScopeZero.Core.Security;

namespace ScopeZero.App.Features.Proxy;

/// <summary>Flags HTTPS pages that load resources over plain HTTP.</summary>
internal sealed partial class MixedContentCheck : IFlowCheck
{
    private static readonly HashSet<string> PassiveTags = new(StringComparer.OrdinalIgnoreCase) { "img", "audio", "video", "source" };

    /// <inheritdoc />
    public IEnumerable<SecurityFinding> Inspect(FlowScanContext context)
    {
        if (context.Uri?.Scheme != Uri.UriSchemeHttps || !context.ResponseContentTypeContains("html"))
        {
            yield break;
        }

        var resources = FindInsecureResources(context.ResponseText).ToList();
        var active = resources.Where(r => !PassiveTags.Contains(r.Tag)).ToList();
        var passive = resources.Where(r => PassiveTags.Contains(r.Tag)).ToList();
        if (active.Count > 0)
        {
            yield return new SecurityFinding("mixed-content:active", FindingSeverity.Medium,
                "HTTPS page loads scripts, styles, frames or forms over HTTP", Describe(active));
        }

        if (passive.Count > 0)
        {
            yield return new SecurityFinding("mixed-content:passive", FindingSeverity.Low,
                "HTTPS page loads media over HTTP", Describe(passive));
        }
    }

    private static IEnumerable<(string Tag, string Url)> FindInsecureResources(string html)
    {
        foreach (Match tag in ResourceTag().Matches(html))
        {
            var name = tag.Groups["tag"].Value;
            var attributes = ParseAttributes(tag.Groups["attrs"].Value);

            // <link> only loads a resource for stylesheets; canonical or alternate links are plain references.
            if (name.Equals("link", StringComparison.OrdinalIgnoreCase) &&
                !(attributes.GetValueOrDefault("rel") ?? string.Empty)
                    .Split((char[]?)null, StringSplitOptions.RemoveEmptyEntries)
                    .Contains("stylesheet", StringComparer.OrdinalIgnoreCase))
            {
                continue;
            }

            if (attributes.GetValueOrDefault(ResourceAttribute(name))?.Trim() is { } url &&
                url.StartsWith("http://", StringComparison.OrdinalIgnoreCase))
            {
                yield return (name, url);
            }
        }
    }

    private static string ResourceAttribute(string tag) => tag.ToLowerInvariant() switch
    {
        "link" => "href",
        "form" => "action",
        "object" => "data",
        _ => "src",
    };

    // Reads complete attribute names in order, consuming quoted values so their contents are never taken for attributes.
    private static Dictionary<string, string> ParseAttributes(string text)
    {
        var attributes = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        for (var match = Attribute().Match(text); match.Success && match.Length > 0; match = match.NextMatch())
        {
            attributes.TryAdd(match.Groups["name"].Value, match.Groups["value"].Value);
        }

        return attributes;
    }

    private static string Describe(List<(string Tag, string Url)> resources) =>
        $"{resources.Count} reference(s), first: <{resources[0].Tag}> {resources[0].Url}";

    [GeneratedRegex("""<(?<tag>script|iframe|frame|link|form|embed|object|img|audio|video|source)(?=[\s/>])(?<attrs>(?:"[^"]*"|'[^']*'|[^"'>])*)>""", RegexOptions.IgnoreCase, 100)]
    private static partial Regex ResourceTag();

    [GeneratedRegex("""\G[\s/]*(?<name>[^\s"'>/=]+)(?:\s*=\s*(?:"(?<value>[^"]*)"|'(?<value>[^']*)'|(?<value>[^\s"'>]*)))?""", 0, 100)]
    private static partial Regex Attribute();
}
