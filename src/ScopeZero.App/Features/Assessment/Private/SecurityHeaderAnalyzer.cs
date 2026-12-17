using System.Globalization;
using System.Text.RegularExpressions;
using ScopeZero.Core.Security;

namespace ScopeZero.App.Features.Assessment;

/// <summary>Grades security headers and cookie attributes of an HTTP response.</summary>
internal sealed partial class SecurityHeaderAnalyzer : ISecurityHeaderAnalyzer
{
    private const long RecommendedHstsSeconds = 15_552_000; // 180 days

    private static readonly (string Header, string Advice, FindingSeverity Severity)[] RequiredHeaders =
    [
        ("Strict-Transport-Security", "HTTPS site does not set HSTS; browsers may accept a later downgrade to HTTP.", FindingSeverity.Medium),
        ("Content-Security-Policy", "No Content-Security-Policy header was found.", FindingSeverity.Low),
        ("X-Content-Type-Options", "No X-Content-Type-Options header was found.", FindingSeverity.Low),
        ("Referrer-Policy", "No Referrer-Policy header was found.", FindingSeverity.Info),
    ];

    private static readonly string[] ReferrerPolicies =
    [
        "no-referrer", "no-referrer-when-downgrade", "same-origin", "origin", "strict-origin",
        "origin-when-cross-origin", "strict-origin-when-cross-origin", "unsafe-url",
    ];

    private static readonly string[] VersionHeaders = ["Server", "X-Powered-By", "X-AspNet-Version", "X-AspNetMvc-Version"];

    /// <inheritdoc />
    public IReadOnlyList<SecurityFinding> Analyze(SecurityHeaderInput input)
    {
        var findings = new List<SecurityFinding>();
        var response = new HeaderLookup(input.Headers);
        var isHttps = input.Url.Scheme == Uri.UriSchemeHttps;

        AnalyzeMissing(response, isHttps, findings);
        if (isHttps)
        {
            AnalyzeHsts(response, findings);
        }

        var csp = ContentSecurityPolicy.Parse(response.All("Content-Security-Policy"));
        AnalyzeCsp(csp, findings);
        AnalyzeFraming(response, csp, findings);
        AnalyzeContentTypeOptions(response, findings);
        AnalyzeReferrerPolicy(response, findings);
        AnalyzeCors(input.CorsHeaders is null ? response : new HeaderLookup(input.CorsHeaders), input.RequestOrigin, findings);
        AnalyzeVersionDisclosure(response, findings);
        AnalyzeCookies(response, isHttps, findings);
        return findings;
    }

    private static void AnalyzeMissing(HeaderLookup response, bool isHttps, List<SecurityFinding> findings)
    {
        foreach (var (header, advice, severity) in RequiredHeaders)
        {
            if (response.First(header) is null && (header != "Strict-Transport-Security" || isHttps))
            {
                findings.Add(new SecurityFinding($"http:header:{header}", severity, advice, $"Missing response header: {header}"));
            }
        }
    }

    private static void AnalyzeHsts(HeaderLookup response, List<SecurityFinding> findings)
    {
        if (response.First("Strict-Transport-Security") is not { } hsts)
        {
            return;
        }

        var directives = hsts.Split(';', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries);
        var maxAgeText = directives
            .Select(d => d.Split('=', 2, StringSplitOptions.TrimEntries))
            .FirstOrDefault(p => p[0].Equals("max-age", StringComparison.OrdinalIgnoreCase) && p.Length == 2)?[1].Trim('"');
        var evidence = $"Strict-Transport-Security: {hsts}";
        if (!long.TryParse(maxAgeText, NumberStyles.None, CultureInfo.InvariantCulture, out var maxAge))
        {
            findings.Add(new SecurityFinding("http:hsts:invalid", FindingSeverity.Low, "HSTS header has no valid max-age", evidence));
            return;
        }

        if (maxAge == 0)
        {
            findings.Add(new SecurityFinding("http:hsts:disabled", FindingSeverity.Medium, "HSTS is disabled with max-age=0", evidence));
            return;
        }

        if (maxAge < RecommendedHstsSeconds)
        {
            findings.Add(new SecurityFinding("http:hsts:short", FindingSeverity.Low,
                $"HSTS max-age is shorter than 180 days ({maxAge / 86_400} days)", evidence));
        }

        if (!directives.Any(d => d.Equals("includeSubDomains", StringComparison.OrdinalIgnoreCase)))
        {
            findings.Add(new SecurityFinding("http:hsts:subdomains", FindingSeverity.Info, "HSTS does not include subdomains", evidence));
        }
    }

    private static void AnalyzeCsp(IReadOnlyList<ContentSecurityPolicy> policies, List<SecurityFinding> findings)
    {
        if (policies.Count == 0)
        {
            return;
        }

        var evidence = $"Content-Security-Policy: {string.Join(", ", policies.Select(p => p.Raw))}";
        var unrestrictedElements = policies.All(p => p.ScriptElementSources is null);
        var unrestrictedAttributes = policies.All(p => p.ScriptAttributeSources is null);
        if (unrestrictedElements || unrestrictedAttributes)
        {
            findings.Add(new SecurityFinding("http:csp:script-src", FindingSeverity.Medium,
                unrestrictedElements && unrestrictedAttributes
                    ? "Content-Security-Policy does not restrict scripts (no script-src or default-src)"
                    : $"Content-Security-Policy does not restrict script {(unrestrictedElements ? "elements" : "attributes")}", evidence));
        }

        if ((policies.All(p => AllowsUnsafeInline(p.ScriptElementSources)) &&
             policies.Any(p => p.ScriptElementSources is not null)) ||
            (policies.All(p => AllowsUnsafeInline(p.ScriptAttributeSources)) &&
             policies.Any(p => p.ScriptAttributeSources is not null)))
        {
            findings.Add(new SecurityFinding("http:csp:unsafe-inline", FindingSeverity.Medium,
                "Content-Security-Policy allows inline scripts ('unsafe-inline')", evidence));
        }

        if (policies.All(p => p.ScriptSources is null || p.ScriptSources.Contains("'unsafe-eval'", StringComparer.OrdinalIgnoreCase)) &&
            policies.Any(p => p.ScriptSources?.Contains("'unsafe-eval'", StringComparer.OrdinalIgnoreCase) == true))
        {
            findings.Add(new SecurityFinding("http:csp:unsafe-eval", FindingSeverity.Low,
                "Content-Security-Policy allows eval() ('unsafe-eval')", evidence));
        }

        var wildcard = new[] { "*", "http:", "https:", "data:" }
            .FirstOrDefault(source => policies.All(p => AllowsBroadSource(p.ScriptElementSources, source)) &&
                                      policies.Any(p => p.ScriptElementSources is not null));
        if (wildcard is not null)
        {
            findings.Add(new SecurityFinding("http:csp:wildcard", FindingSeverity.Medium,
                $"Content-Security-Policy allows scripts from any source ({wildcard})", evidence));
        }
    }

    private static bool AllowsUnsafeInline(IReadOnlyList<string>? sources) =>
        sources is null ||
        (sources.Contains("'unsafe-inline'", StringComparer.OrdinalIgnoreCase) &&
         !sources.Any(s => NonceOrHashSource().IsMatch(s) || s.Equals("'strict-dynamic'", StringComparison.OrdinalIgnoreCase)));

    // CSP3 nonce-source and hash-source grammar; other algorithms such as sha1 are not recognized by browsers.
    [GeneratedRegex("^'(?:nonce|sha256|sha384|sha512)-[A-Za-z0-9+/_-]+={0,2}'$", RegexOptions.IgnoreCase)]
    private static partial Regex NonceOrHashSource();

    private static bool AllowsBroadSource(IReadOnlyList<string>? sources, string source)
    {
        if (sources is null)
        {
            return true;
        }

        if (sources.Contains("'strict-dynamic'", StringComparer.OrdinalIgnoreCase))
        {
            return false;
        }

        // CSP upgrades http: to https:; * does not cover non-network schemes such as data:.
        return sources.Contains(source, StringComparer.OrdinalIgnoreCase) ||
               (source is "http:" or "https:" && sources.Contains("*", StringComparer.OrdinalIgnoreCase)) ||
               (source == "https:" && sources.Contains("http:", StringComparer.OrdinalIgnoreCase));
    }

    private static void AnalyzeFraming(HeaderLookup response, IReadOnlyList<ContentSecurityPolicy> policies, List<SecurityFinding> findings)
    {
        var isHtml = response.First("Content-Type")?.Contains("html", StringComparison.OrdinalIgnoreCase) ?? false;
        if (!isHtml)
        {
            return;
        }

        var ancestors = policies.Where(p => p.Has("frame-ancestors")).Select(p => p.Directives["frame-ancestors"]).ToList();
        if (ancestors.Count > 0)
        {
            // An enforced frame-ancestors directive makes browsers ignore X-Frame-Options.
            if (ancestors.All(AllowsAnyAncestor))
            {
                findings.Add(new SecurityFinding("http:framing", FindingSeverity.Low,
                    "Page can be framed by other sites (clickjacking)",
                    $"Content-Security-Policy frame-ancestors allows any site: {string.Join(", ", ancestors.Select(a => string.Join(' ', a)))}"));
            }

            return;
        }

        var xfo = response.All("X-Frame-Options").ToList();
        if (xfo.Count == 0)
        {
            findings.Add(new SecurityFinding("http:framing", FindingSeverity.Low,
                "Page can be framed by other sites (clickjacking)",
                "Neither X-Frame-Options nor a Content-Security-Policy frame-ancestors directive is set."));
        }
        else if (!XFrameOptionsBlocksFraming(xfo))
        {
            findings.Add(new SecurityFinding("http:framing", FindingSeverity.Low,
                "Page can be framed by other sites (clickjacking)",
                $"X-Frame-Options is not DENY or SAMEORIGIN, so browsers ignore it: {string.Join(", ", xfo)}"));
        }
    }

    private static bool AllowsAnyAncestor(IReadOnlyList<string> sources) =>
        sources.Any(s => s is "*" || s.Equals("http:", StringComparison.OrdinalIgnoreCase) ||
                         s.Equals("https:", StringComparison.OrdinalIgnoreCase));

    // Follows the HTML standard's X-Frame-Options processing.
    private static bool XFrameOptionsBlocksFraming(IEnumerable<string> headers)
    {
        var values = headers
            .SelectMany(h => h.Split(',', StringSplitOptions.TrimEntries))
            .Select(v => v.ToLowerInvariant())
            .ToHashSet();
        if (values.Count > 1)
        {
            return values.Overlaps(["deny", "sameorigin", "allowall"]);
        }

        return values.Single() is "deny" or "sameorigin";
    }

    private static void AnalyzeContentTypeOptions(HeaderLookup response, List<SecurityFinding> findings)
    {
        if (response.First("X-Content-Type-Options") is { } value && !value.Trim().Equals("nosniff", StringComparison.OrdinalIgnoreCase))
        {
            findings.Add(new SecurityFinding("http:nosniff", FindingSeverity.Low, "X-Content-Type-Options is not 'nosniff'",
                $"X-Content-Type-Options: {value}"));
        }
    }

    private static void AnalyzeReferrerPolicy(HeaderLookup response, List<SecurityFinding> findings)
    {
        var headers = response.All("Referrer-Policy").ToList();
        if (headers.Count == 0)
        {
            return;
        }

        // Browsers use the last policy they recognize.
        var value = string.Join(", ", headers);
        var effective = value.Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries)
            .LastOrDefault(p => ReferrerPolicies.Contains(p, StringComparer.OrdinalIgnoreCase)) ?? string.Empty;
        if (effective.Equals("unsafe-url", StringComparison.OrdinalIgnoreCase))
        {
            findings.Add(new SecurityFinding("http:referrer", FindingSeverity.Low,
                "Referrer-Policy sends full URLs to every site, including over HTTP", $"Referrer-Policy: {value}"));
        }
        else if (effective.Equals("no-referrer-when-downgrade", StringComparison.OrdinalIgnoreCase))
        {
            findings.Add(new SecurityFinding("http:referrer", FindingSeverity.Info,
                "Referrer-Policy sends full URLs to other HTTPS sites", $"Referrer-Policy: {value}"));
        }
    }

    private static void AnalyzeCors(HeaderLookup response, string? requestOrigin, List<SecurityFinding> findings)
    {
        if (response.First("Access-Control-Allow-Origin")?.Trim() is not { } allowed)
        {
            return;
        }

        // Fetch only honors the exact, case-sensitive value "true".
        var credentials = string.Equals(response.First("Access-Control-Allow-Credentials")?.Trim(), "true", StringComparison.Ordinal);
        var evidence = $"Access-Control-Allow-Origin: {allowed}; Access-Control-Allow-Credentials: {(credentials ? "true" : "not set")}";
        if (requestOrigin is not null && allowed.Equals(requestOrigin, StringComparison.OrdinalIgnoreCase))
        {
            findings.Add(new SecurityFinding("http:cors:reflected", credentials ? FindingSeverity.High : FindingSeverity.Medium,
                credentials ? "CORS reflects any origin and allows credentials" : "CORS reflects any origin",
                $"Request Origin {requestOrigin} was echoed back. {evidence}"));
        }
        else if (allowed.Equals("null", StringComparison.OrdinalIgnoreCase))
        {
            findings.Add(new SecurityFinding("http:cors:null", credentials ? FindingSeverity.High : FindingSeverity.Medium,
                "CORS trusts the 'null' origin (sandboxed iframes and local files)", evidence));
        }
        else if (allowed == "*" && credentials)
        {
            findings.Add(new SecurityFinding("http:cors:wildcard-credentials", FindingSeverity.Low,
                "CORS combines a wildcard origin with credentials", $"Browsers reject this combination, which suggests a misconfiguration. {evidence}"));
        }
    }

    private static void AnalyzeVersionDisclosure(HeaderLookup response, List<SecurityFinding> findings)
    {
        foreach (var header in VersionHeaders)
        {
            if (response.First(header) is { } value && value.Any(char.IsAsciiDigit))
            {
                findings.Add(new SecurityFinding($"http:disclosure:{header}", FindingSeverity.Info,
                    $"{header} header discloses software version", $"{header}: {value}"));
            }
        }
    }

    private static void AnalyzeCookies(HeaderLookup response, bool isHttps, List<SecurityFinding> findings)
    {
        foreach (var cookie in response.All("Set-Cookie").Select(SetCookieHeader.Parse))
        {
            var name = cookie.Name;
            if (!cookie.Secure && isHttps)
            {
                findings.Add(new SecurityFinding($"cookie:{name}:secure", FindingSeverity.Medium, $"Cookie '{name}' is missing Secure", cookie.Flags));
            }

            if (!cookie.HttpOnly)
            {
                findings.Add(new SecurityFinding($"cookie:{name}:httponly", FindingSeverity.Low, $"Cookie '{name}' is missing HttpOnly", cookie.Flags));
            }

            if (cookie.SameSite is null)
            {
                findings.Add(new SecurityFinding($"cookie:{name}:samesite", FindingSeverity.Low, $"Cookie '{name}' has no SameSite setting", cookie.Flags));
            }
            else if (cookie.SameSite.Equals("None", StringComparison.OrdinalIgnoreCase) && !cookie.Secure)
            {
                findings.Add(new SecurityFinding($"cookie:{name}:samesite-none", FindingSeverity.Medium,
                    $"Cookie '{name}' uses SameSite=None without Secure", $"Browsers reject such cookies. {cookie.Flags}"));
            }

            var violatesHostPrefix = name.StartsWith("__Host-", StringComparison.Ordinal) &&
                                     (!cookie.Secure || cookie.Domain is not null || cookie.Path != "/");
            var violatesSecurePrefix = name.StartsWith("__Secure-", StringComparison.Ordinal) && !cookie.Secure;
            if (violatesHostPrefix || violatesSecurePrefix)
            {
                findings.Add(new SecurityFinding($"cookie:{name}:prefix", FindingSeverity.Low,
                    $"Cookie '{name}' does not meet its name prefix requirements",
                    $"Browsers reject it. {cookie.Flags}; Path: {cookie.Path ?? "missing"}; Domain: {cookie.Domain ?? "not set"}"));
            }
        }
    }

    private sealed class HeaderLookup(IReadOnlyList<KeyValuePair<string, string>> headers)
    {
        public string? First(string name) => All(name).FirstOrDefault();

        public IEnumerable<string> All(string name) =>
            headers.Where(h => h.Key.Equals(name, StringComparison.OrdinalIgnoreCase)).Select(h => h.Value);
    }
}
