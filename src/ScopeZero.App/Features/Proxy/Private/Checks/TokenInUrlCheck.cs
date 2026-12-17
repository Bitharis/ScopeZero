using System.Text.RegularExpressions;
using ScopeZero.Core.Security;

namespace ScopeZero.App.Features.Proxy;

/// <summary>Flags credentials carried in URLs, where they leak into logs, history and Referer headers.</summary>
internal sealed partial class TokenInUrlCheck : IFlowCheck
{
    private static readonly HashSet<string> SensitiveParameters = new(StringComparer.OrdinalIgnoreCase)
    {
        "access_token", "id_token", "refresh_token", "token", "auth", "auth_token", "api_key", "apikey",
        "password", "passwd", "pwd", "secret", "client_secret", "session", "sessionid", "jsessionid",
    };

    /// <inheritdoc />
    public IEnumerable<SecurityFinding> Inspect(FlowScanContext context)
    {
        if (context.Uri is not { } uri)
        {
            yield break;
        }

        foreach (var (name, value) in QueryParameters(uri.Query))
        {
            if (value.Length > 0 && SensitiveParameters.Contains(name))
            {
                yield return new SecurityFinding($"url:param:{name}", FindingSeverity.Medium,
                    $"Credential '{name}' sent in the URL", $"{name}={SecretMask.Mask(value)}");
            }
        }

        if (Jwt().Match(uri.PathAndQuery) is { Success: true } jwt)
        {
            yield return new SecurityFinding("url:jwt", FindingSeverity.Medium, "JSON Web Token sent in the URL",
                SecretMask.Mask(jwt.Value));
        }
    }

    private static IEnumerable<(string Name, string Value)> QueryParameters(string query)
    {
        foreach (var pair in query.TrimStart('?').Split('&', StringSplitOptions.RemoveEmptyEntries))
        {
            var parts = pair.Split('=', 2);
            yield return (Uri.UnescapeDataString(parts[0]), parts.Length > 1 ? Uri.UnescapeDataString(parts[1]) : string.Empty);
        }
    }

    [GeneratedRegex(@"eyJ[A-Za-z0-9_-]{5,}\.eyJ[A-Za-z0-9_-]{5,}\.[A-Za-z0-9_-]*", RegexOptions.None, 100)]
    private static partial Regex Jwt();
}
