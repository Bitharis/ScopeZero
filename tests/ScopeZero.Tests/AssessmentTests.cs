using System.Net;
using System.Net.Sockets;
using System.Security.Authentication;
using ScopeZero.App.Features.Assessment;
using ScopeZero.App.Features.Http;
using ScopeZero.App.Features.PortScan;
using ScopeZero.App.Features.Tls;
using ScopeZero.Core.Security;

namespace ScopeZero.Tests;

/// <summary>Tests assessment validation, execution, persistence, and comparison behavior.</summary>
public sealed class AssessmentTests : IDisposable
{
    private readonly string _dir = Path.Combine(Path.GetTempPath(), Path.GetRandomFileName());
    private readonly IAssessmentService _assessment = CreateService(new PortScanner(), new TlsInspector(), new HttpProbeService());

    public void Dispose()
    {
        if (Directory.Exists(_dir))
        {
            Directory.Delete(_dir, true);
        }
    }

    [Fact]
    public void BuildDefinition_RequiresExactValidTargetsAndLimits()
    {
        Assert.True(_assessment.TryBuildDefinition("test", "https://example.com;localhost:8443", "80,443,8000-8002",
            out var definition, out _));
        Assert.Equal(2, definition.Targets.Count);
        Assert.Equal([80, 443, 8000, 8001, 8002], definition.Ports);

        Assert.False(_assessment.TryBuildDefinition("test", "*.example.com", "", out _, out _));
        Assert.False(_assessment.TryBuildDefinition("test", "10.0.0.0/24", "", out _, out _));
        Assert.False(_assessment.TryBuildDefinition("test", "https://user:secret@example.com/", "", out _, out _));
        Assert.False(_assessment.TryBuildDefinition("test", "https://example.com", "1-100", out _, out _));
        Assert.False(_assessment.TryBuildDefinition("", "example.com", "", out _, out _));
    }

    [Fact]
    public async Task RunAsync_ChecksLocalHttpAndFindsMissingHeaders()
    {
        using var server = new HttpListener();
        var port = FreePort();
        server.Prefixes.Add($"http://127.0.0.1:{port}/");
        server.Start();
        _ = Task.Run(async () =>
        {
            var context = await server.GetContextAsync();
            context.Response.ContentType = "text/plain";
            context.Response.Headers.Add("Set-Cookie", "session=private-cookie-value; Path=/");
            await context.Response.OutputStream.WriteAsync("ok"u8.ToArray());
            context.Response.Close();
        });

        var definition = new AssessmentDefinition
        {
            Name = "local test",
            Targets = [$"http://127.0.0.1:{port}/"],
        };

        var run = await _assessment.RunAsync(definition);

        Assert.Contains(run.Findings, f => f.Key == "dns" && f.Summary == "Host name resolved");
        Assert.Contains(run.Findings, f => f.Key == "http:status" && f.Summary.Contains("200"));
        Assert.Contains(run.Findings, f => f.Key == "http:header:Content-Security-Policy");
        Assert.DoesNotContain(run.Findings, f => f.Key == "http:header:Strict-Transport-Security");
        Assert.Contains(run.Findings, f => f.Key == "cookie:session:httponly");
        Assert.DoesNotContain(run.Findings, f => f.Evidence.Contains("private-cookie-value", StringComparison.Ordinal));
    }

    [Fact]
    public async Task RunAsync_UsesInjectedNetworkServices()
    {
        var ports = new FakePortScanner();
        var tls = new FakeTlsInspector();
        var http = new FakeHttpProbeService();
        IAssessmentService assessment = CreateService(ports, tls, http);
        using var stop = new CancellationTokenSource();

        var run = await assessment.RunAsync(new AssessmentDefinition
        {
            Name = "injected",
            Targets = ["https://127.0.0.1:8443/"],
            Ports = [1234],
        }, ct: stop.Token);

        Assert.Equal(("127.0.0.1", 1234, stop.Token), ports.Probe);
        Assert.Equal(("127.0.0.1", 8443, stop.Token), tls.Inspection);
        Assert.All(http.Requests, r => Assert.Equal(("https://127.0.0.1:8443/", stop.Token), (r.Request.Url, r.Token)));
        Assert.Collection(http.Requests,
            baseline => Assert.False(baseline.Request.Headers?.ContainsKey("Origin") ?? false),
            cors => Assert.Equal(AssessmentService.CorsProbeOrigin, cors.Request.Headers?["Origin"]));
        Assert.Contains(run.Findings, finding => finding.Key == "http:status" && finding.Summary.Contains("200"));
        Assert.Contains(run.Findings, finding => finding.Key == "http:header:Content-Security-Policy");
        Assert.Contains(run.Findings, finding => finding.Key == "http:cors:reflected");
        Assert.Contains(run.Findings, finding => finding.Key == "port:1234");
        Assert.Contains(run.Findings, finding => finding.Key == "tls:protocol");
    }

    [Fact]
    public async Task RunAsync_GradesHeadersAgainstFinalRedirectUrl()
    {
        var http = new FakeHttpProbeService
        {
            RedirectTo = "https://127.0.0.1:8443/",
            Headers = [new("Strict-Transport-Security", "max-age=3600"), new("Set-Cookie", "sid=x; HttpOnly; SameSite=Lax")],
        };
        IAssessmentService assessment = CreateService(new FakePortScanner(), new FakeTlsInspector(), http);

        var run = await assessment.RunAsync(new AssessmentDefinition { Name = "redirect", Targets = ["http://127.0.0.1:8080/"] });

        Assert.Contains(run.Findings, finding => finding.Key == "http:hsts:short");
        Assert.Contains(run.Findings, finding => finding.Key == "cookie:sid:secure");
    }

    [Fact]
    public void Store_SavesDefinitionsRunsAndFindsPreviousRun()
    {
        var store = new AssessmentStore(Path.Combine(_dir, "archive.json"));
        var definition = new AssessmentDefinition { Name = "one", Targets = ["example.com"] };
        store.SaveDefinition(definition);
        var older = new AssessmentRun { AssessmentName = "one", StartedAt = DateTimeOffset.UtcNow.AddMinutes(-1) };
        var newer = new AssessmentRun { AssessmentName = "one", StartedAt = DateTimeOffset.UtcNow };
        store.SaveRun(older);
        store.SaveRun(newer);

        Assert.Single(store.List());
        Assert.Equal(2, store.Runs("one").Count);
        Assert.Equal(older.Id, store.PreviousRun("one", newer.Id)!.Id);
    }

    [Fact]
    public void Compare_ReportsNewAndResolvedFindings()
    {
        var old = new AssessmentRun
        {
            Findings =
            [
                new AssessmentFinding { Target = "host", Key = "dns", Summary = "DNS" },
                new AssessmentFinding { Target = "host", Key = "tls", Summary = "TLS" },
            ],
        };
        var current = new AssessmentRun
        {
            Findings =
            [
                new AssessmentFinding { Target = "host", Key = "dns", Summary = "DNS" },
                new AssessmentFinding { Target = "other", Key = "tls", Summary = "TLS" },
            ],
        };

        var diff = _assessment.Compare(old, current);

        Assert.Equal("other", Assert.Single(diff.NewFindings).Target);
        Assert.Equal("host", Assert.Single(diff.ResolvedFindings).Target);
    }

    [Fact]
    public void HeaderAnalyzer_GradesWeakValuesWithoutLeakingCookieValues()
    {
        var headers = new Dictionary<string, string>
        {
            ["Content-Type"] = "text/html",
            ["Strict-Transport-Security"] = "max-age=3600",
            ["Content-Security-Policy"] = "default-src 'self'; script-src 'self' 'unsafe-inline' https:",
            ["Access-Control-Allow-Origin"] = AssessmentService.CorsProbeOrigin,
            ["Access-Control-Allow-Credentials"] = "true",
            ["Server"] = "nginx/1.18.0",
            ["Set-Cookie"] = "sid=top-secret-value; SameSite=None; HttpOnly",
        }.ToList();

        var findings = new SecurityHeaderAnalyzer()
            .Analyze(new SecurityHeaderInput(new Uri("https://example.com/"), headers, AssessmentService.CorsProbeOrigin))
            .ToDictionary(f => f.Key);

        Assert.Equal(FindingSeverity.Low, findings["http:hsts:short"].Severity);
        Assert.Contains("http:hsts:subdomains", findings.Keys);
        Assert.Contains("http:csp:unsafe-inline", findings.Keys);
        Assert.Contains("http:csp:wildcard", findings.Keys);
        Assert.Contains("http:framing", findings.Keys);
        Assert.Equal(FindingSeverity.High, findings["http:cors:reflected"].Severity);
        Assert.Contains("http:disclosure:Server", findings.Keys);
        Assert.Contains("cookie:sid:secure", findings.Keys);
        Assert.Contains("cookie:sid:samesite-none", findings.Keys);
        Assert.DoesNotContain("cookie:sid:httponly", findings.Keys);
        Assert.DoesNotContain(findings.Values, f => f.Evidence.Contains("top-secret-value", StringComparison.Ordinal));
    }

    [Fact]
    public void HeaderAnalyzer_AcceptsStrongConfiguration()
    {
        List<KeyValuePair<string, string>> headers =
        [
            new("Content-Type", "text/html; charset=utf-8"),
            new("Strict-Transport-Security", "max-age=31536000; includeSubDomains; preload"),
            // A nonce makes browsers ignore 'unsafe-inline', which is kept only for old browsers.
            new("Content-Security-Policy", "script-src 'nonce-abc123' 'unsafe-inline' 'strict-dynamic'; frame-ancestors 'none'"),
            new("X-Content-Type-Options", "nosniff"),
            new("Referrer-Policy", "strict-origin-when-cross-origin"),
            new("Access-Control-Allow-Origin", "https://app.example.com"),
            new("Set-Cookie", "__Host-id=abc; Secure; HttpOnly; SameSite=Lax; Path=/"),
        ];

        var findings = new SecurityHeaderAnalyzer()
            .Analyze(new SecurityHeaderInput(new Uri("https://example.com/"), headers, AssessmentService.CorsProbeOrigin));

        Assert.Empty(findings);
    }

    [Theory]
    [InlineData("script-src 'none'; script-src-elem * 'unsafe-inline'", true, true, false, false)]
    [InlineData("script-src 'unsafe-inline' https:; script-src-elem 'none'; script-src-attr 'none'", false, false, false, false)]
    [InlineData("script-src 'none'; script-src-attr 'unsafe-inline' *", true, false, false, false)]
    [InlineData("default-src 'unsafe-inline' https:; script-src-elem 'none'", true, false, false, false)]
    [InlineData("default-src 'none'; script-src * 'unsafe-inline'; script-src-attr 'none'", true, true, false, false)]
    [InlineData("script-src 'unsafe-eval'; script-src-elem 'none'; script-src-attr 'none'", false, false, true, false)]
    [InlineData("script-src 'none'; script-src-elem 'unsafe-eval'; script-src-attr 'unsafe-eval'", false, false, false, false)]
    [InlineData("default-src 'unsafe-eval'; script-src-elem 'none'; script-src-attr 'none'", false, false, true, false)]
    [InlineData("default-src 'unsafe-eval'; script-src 'none'", false, false, false, false)]
    [InlineData("script-src 'none'; script-src-elem 'nonce-abc' 'unsafe-inline'; script-src-attr 'unsafe-inline'", true, false, false, false)]
    [InlineData("script-src 'unsafe-inline'; script-src-elem; script-src-attr 'none'", false, false, false, false)]
    [InlineData("script-src-elem 'none'; script-src-attr 'none'", false, false, false, false)]
    [InlineData("script-src-elem * 'unsafe-inline'", true, true, false, true)]
    [InlineData("script-src-attr 'unsafe-inline'", true, false, false, true)]
    public void HeaderAnalyzer_UsesEffectiveScriptSources(
        string policy, bool inline, bool wildcard, bool eval, bool unrestricted)
    {
        List<KeyValuePair<string, string>> headers = [new("Content-Security-Policy", policy)];
        var findings = new SecurityHeaderAnalyzer()
            .Analyze(new SecurityHeaderInput(new Uri("https://example.com/"), headers))
            .Select(finding => finding.Key)
            .ToList();

        Assert.Equal(inline, findings.Contains("http:csp:unsafe-inline"));
        Assert.Equal(wildcard, findings.Contains("http:csp:wildcard"));
        Assert.Equal(eval, findings.Contains("http:csp:unsafe-eval"));
        Assert.Equal(unrestricted, findings.Contains("http:csp:script-src"));
    }

    [Theory]
    [InlineData(false, false)]
    [InlineData(false, true)]
    [InlineData(true, false)]
    [InlineData(true, true)]
    public void HeaderAnalyzer_CombinesEnforcingPolicies(bool commaSeparated, bool reverse)
    {
        var permissive = "script-src * 'unsafe-inline' 'unsafe-eval'";
        var restrictive = "script-src 'none'; frame-ancestors 'none'";
        var policies = reverse ? new[] { restrictive, permissive } : [permissive, restrictive];
        List<KeyValuePair<string, string>> headers = [new("Content-Type", "text/html")];
        if (commaSeparated)
        {
            headers.Add(new("Content-Security-Policy", string.Join(", ", policies)));
        }
        else
        {
            headers.AddRange(policies.Select(policy => new KeyValuePair<string, string>("Content-Security-Policy", policy)));
        }

        var findings = new SecurityHeaderAnalyzer()
            .Analyze(new SecurityHeaderInput(new Uri("https://example.com/"), headers));

        Assert.DoesNotContain(findings, finding => finding.Key is "http:csp:wildcard" or "http:csp:unsafe-inline"
            or "http:csp:unsafe-eval" or "http:csp:script-src" or "http:framing");
    }

    [Theory]
    [InlineData("script-src * 'unsafe-inline' 'unsafe-eval'", "frame-ancestors 'none'", true, true, true, false)]
    [InlineData("script-src * 'unsafe-inline' 'unsafe-eval'", "script-src 'self'", false, false, false, false)]
    [InlineData("script-src-elem 'none'; script-src-attr 'unsafe-inline'", "script-src-elem 'unsafe-inline'; script-src-attr 'none'", false, false, false, false)]
    [InlineData("script-src-elem 'none'", "script-src-attr 'none'", false, false, false, false)]
    [InlineData("script-src http:", "script-src https:", false, true, false, false)]
    [InlineData("script-src *", "script-src data:", false, false, false, false)]
    [InlineData("script-src 'none'", "script-src *; script-src 'none'", false, false, false, false)]
    [InlineData("script-src 'nonce-abc' 'strict-dynamic' https:", "frame-ancestors 'none'", false, false, false, false)]
    public void HeaderAnalyzer_IntersectsScriptPolicies(
        string first, string second, bool inline, bool wildcard, bool eval, bool unrestricted)
    {
        List<KeyValuePair<string, string>> headers =
        [
            new("Content-Security-Policy", first),
            new("content-security-policy", second),
        ];
        var findings = new SecurityHeaderAnalyzer()
            .Analyze(new SecurityHeaderInput(new Uri("https://example.com/"), headers));

        Assert.Equal(inline, findings.Any(finding => finding.Key == "http:csp:unsafe-inline"));
        Assert.Equal(wildcard, findings.Any(finding => finding.Key == "http:csp:wildcard"));
        Assert.Equal(eval, findings.Any(finding => finding.Key == "http:csp:unsafe-eval"));
        Assert.Equal(unrestricted, findings.Any(finding => finding.Key == "http:csp:script-src"));
        Assert.All(findings.Where(finding => finding.Key.StartsWith("http:csp:", StringComparison.Ordinal)),
            finding => Assert.Contains(second, finding.Evidence));
    }

    [Theory]
    [InlineData("script-src 'sha1-abc' 'unsafe-inline'", true)]
    [InlineData("script-src 'nonce-' 'unsafe-inline'", true)]
    [InlineData("script-src 'sha256-B2yPHKaXnvFWtRChIbabYmUBFZdVfKKXHbWtWidDVF8=' 'unsafe-inline'", false)]
    public void HeaderAnalyzer_RequiresValidNonceOrHashToIgnoreUnsafeInline(string policy, bool inline)
    {
        List<KeyValuePair<string, string>> headers = [new("Content-Security-Policy", policy)];
        var findings = new SecurityHeaderAnalyzer().Analyze(new SecurityHeaderInput(new Uri("https://example.com/"), headers));

        Assert.Equal(inline, findings.Any(finding => finding.Key == "http:csp:unsafe-inline"));
    }

    [Theory]
    [InlineData("ALLOWALL", null, true)]
    [InlineData("SAMEORIGIN", null, false)]
    [InlineData("DENY, ALLOWALL", null, false)]
    [InlineData("ALLOW-FROM https://a.example.com", null, true)]
    [InlineData(null, "frame-ancestors *", true)]
    [InlineData("DENY", "frame-ancestors https:", true)]
    [InlineData("ALLOWALL", "frame-ancestors 'self'", false)]
    public void HeaderAnalyzer_ValidatesEffectiveFramingProtection(string? xfo, string? csp, bool framable)
    {
        List<KeyValuePair<string, string>> headers = [new("Content-Type", "text/html")];
        if (xfo is not null) headers.Add(new("X-Frame-Options", xfo));
        if (csp is not null) headers.Add(new("Content-Security-Policy", csp));

        var findings = new SecurityHeaderAnalyzer().Analyze(new SecurityHeaderInput(new Uri("https://example.com/"), headers));

        Assert.Equal(framable, findings.Any(finding => finding.Key == "http:framing"));
    }

    [Theory]
    [InlineData("unsafe-url, future-policy", true)]
    [InlineData("unsafe-url, no-referrer", false)]
    public void HeaderAnalyzer_UsesLastRecognizedReferrerPolicy(string policy, bool flagged)
    {
        List<KeyValuePair<string, string>> headers = [new("Referrer-Policy", policy)];
        var findings = new SecurityHeaderAnalyzer().Analyze(new SecurityHeaderInput(new Uri("https://example.com/"), headers));

        Assert.Equal(flagged, findings.Any(finding => finding.Key == "http:referrer"));
    }

    [Theory]
    [InlineData("true", FindingSeverity.High)]
    [InlineData("True", FindingSeverity.Medium)]
    public void HeaderAnalyzer_MatchesCorsCredentialsCaseSensitively(string credentials, FindingSeverity expected)
    {
        List<KeyValuePair<string, string>> headers =
        [
            new("Access-Control-Allow-Origin", AssessmentService.CorsProbeOrigin),
            new("Access-Control-Allow-Credentials", credentials),
        ];
        var findings = new SecurityHeaderAnalyzer()
            .Analyze(new SecurityHeaderInput(new Uri("https://example.com/"), headers, AssessmentService.CorsProbeOrigin));

        Assert.Equal(expected, Assert.Single(findings, finding => finding.Key == "http:cors:reflected").Severity);
    }

    [Fact]
    public void HeaderAnalyzer_DoesNotEnforceReportOnlyPolicies()
    {
        List<KeyValuePair<string, string>> headers =
        [
            new("Content-Type", "text/html"),
            new("Content-Security-Policy", "script-src * 'unsafe-inline'"),
            new("Content-Security-Policy-Report-Only", "script-src 'none'; frame-ancestors 'none'"),
        ];

        var findings = new SecurityHeaderAnalyzer()
            .Analyze(new SecurityHeaderInput(new Uri("https://example.com/"), headers));

        Assert.Contains(findings, finding => finding.Key == "http:csp:wildcard");
        Assert.Contains(findings, finding => finding.Key == "http:csp:unsafe-inline");
        Assert.Contains(findings, finding => finding.Key == "http:framing");
    }

    private static AssessmentService CreateService(IPortScanner ports, ITlsInspector tls, IHttpProbeService http) =>
        new(ports, new TlsConfigurationAuditor(tls, new TlsConfigurationAnalyzer()), http, new SecurityHeaderAnalyzer());

    private static int FreePort()
    {
        using var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        return ((IPEndPoint)listener.LocalEndpoint).Port;
    }

    private sealed class FakePortScanner : IPortScanner
    {
        public (string Host, int Port, CancellationToken Token)? Probe { get; private set; }

        public IReadOnlyList<int> ParsePorts(string spec) => throw new NotSupportedException();

        public Task<IReadOnlyList<PortResult>> ScanAsync(string host, IReadOnlyList<int> ports, TimeSpan timeout,
            int concurrency, IProgress<PortResult>? progress = null, CancellationToken ct = default) =>
            throw new NotSupportedException();

        public Task<PortResult> ProbeAsync(string host, int port, TimeSpan timeout, CancellationToken ct)
        {
            Probe = (host, port, ct);
            return Task.FromResult(new PortResult(port, true, TimeSpan.Zero));
        }
    }

    private sealed class FakeTlsInspector : ITlsInspector
    {
        public (string Host, int Port, CancellationToken Token)? Inspection { get; private set; }

        public Task<TlsInspection> InspectAsync(string host, int port, CancellationToken ct = default)
        {
            Inspection = (host, port, ct);
            return Task.FromResult(new TlsInspection("test", null, [], [], null));
        }

        public Task<TlsInspection> InspectAsync(string host, int port, SslProtocols protocols, CancellationToken ct = default) =>
            Task.FromResult(new TlsInspection("test", null, [], [], null));
    }

    private sealed class FakeHttpProbeService : IHttpProbeService
    {
        public List<(HttpProbeRequest Request, CancellationToken Token)> Requests { get; } = [];

        public string? RedirectTo { get; init; }

        public IReadOnlyList<KeyValuePair<string, string>> Headers { get; init; } = [];

        public IReadOnlyDictionary<string, string> ParseHeaders(string text) => throw new NotSupportedException();

        // Mimics CORS middleware that rejects foreign origins but echoes them in Access-Control-Allow-Origin.
        public Task<HttpProbeResult> SendAsync(HttpProbeRequest request, CancellationToken ct = default)
        {
            Requests.Add((request, ct));
            if (request.Headers?.TryGetValue("Origin", out var origin) == true)
            {
                return Task.FromResult(new HttpProbeResult([new HttpHop(request.Url, 403, "Forbidden", TimeSpan.Zero)],
                    [new("Access-Control-Allow-Origin", origin), new("Content-Security-Policy", "default-src 'none'")],
                    "", false, TimeSpan.Zero, null));
            }

            HttpHop[] hops = RedirectTo is null
                ? [new HttpHop(request.Url, 200, "OK", TimeSpan.Zero)]
                : [new HttpHop(request.Url, 301, "Moved Permanently", TimeSpan.Zero), new HttpHop(RedirectTo, 200, "OK", TimeSpan.Zero)];
            return Task.FromResult(new HttpProbeResult(hops, Headers, "", false, TimeSpan.Zero, null));
        }
    }
}
