using System.Text.RegularExpressions;
using ScopeZero.Core.Security;

namespace ScopeZero.App.Features.Proxy;

/// <summary>Flags well-known credential formats in response headers and bodies.</summary>
internal sealed partial class SecretExposureCheck : IFlowCheck
{
    private static readonly SecretPattern[] Patterns =
    [
        new("aws-access-key", "AWS access key ID", AwsAccessKey(), FindingSeverity.High),
        new("private-key", "Private key", PrivateKey(), FindingSeverity.High),
        new("github-token", "GitHub token", GitHubToken(), FindingSeverity.High),
        new("slack-token", "Slack token", SlackToken(), FindingSeverity.High),
        new("stripe-secret", "Stripe live secret key", StripeSecret(), FindingSeverity.High),
        new("google-api-key", "Google API key", GoogleApiKey(), FindingSeverity.Medium),
    ];

    // Cookies are expected to carry session secrets, so they are not reported.
    private static readonly string[] IgnoredHeaders = ["Set-Cookie"];

    /// <inheritdoc />
    public IEnumerable<SecurityFinding> Inspect(FlowScanContext context)
    {
        var headerText = string.Join('\n', context.Flow.ResponseHeaders
            .Where(h => !IgnoredHeaders.Contains(h.Key, StringComparer.OrdinalIgnoreCase))
            .Select(h => h.Value));
        foreach (var pattern in Patterns)
        {
            var location = "header";
            var match = pattern.Regex.Match(headerText);
            if (!match.Success)
            {
                location = "body";
                match = pattern.Regex.Match(context.ResponseText);
            }

            if (match.Success)
            {
                yield return new SecurityFinding($"secret:{pattern.Id}", pattern.Severity, $"{pattern.Name} exposed in response",
                    $"Found in response {location}: {SecretMask.Mask(match.Value)}");
            }
        }
    }

    [GeneratedRegex(@"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b", RegexOptions.None, 100)]
    private static partial Regex AwsAccessKey();

    [GeneratedRegex(@"-----BEGIN (?:RSA |EC |DSA |OPENSSH |ENCRYPTED )?PRIVATE KEY-----", RegexOptions.None, 100)]
    private static partial Regex PrivateKey();

    [GeneratedRegex(@"\b(?:gh[pousr]_[A-Za-z0-9]{36,}|github_pat_[A-Za-z0-9_]{22,})\b", RegexOptions.None, 100)]
    private static partial Regex GitHubToken();

    [GeneratedRegex(@"\bxox[abprs]-[A-Za-z0-9-]{10,}", RegexOptions.None, 100)]
    private static partial Regex SlackToken();

    [GeneratedRegex(@"\b[sr]k_live_[0-9A-Za-z]{20,}\b", RegexOptions.None, 100)]
    private static partial Regex StripeSecret();

    [GeneratedRegex(@"\bAIza[0-9A-Za-z_\-]{35}(?![0-9A-Za-z_\-])", RegexOptions.None, 100)]
    private static partial Regex GoogleApiKey();

    private sealed record SecretPattern(string Id, string Name, Regex Regex, FindingSeverity Severity);
}
