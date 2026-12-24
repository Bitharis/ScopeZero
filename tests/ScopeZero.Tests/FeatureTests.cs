using System.Net;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using ScopeZero.App.Features.Decoders;
using ScopeZero.App.Features.Help;
using ScopeZero.App.Features.Http;
using ScopeZero.App.Features.LogViewer;
using ScopeZero.App.Features.Plugins;
using ScopeZero.App.Features.PortScan;
using ScopeZero.App.Features.SystemMonitor;
using ScopeZero.App.Shell;
using ScopeZero.Core.Hosts;
using ScopeZero.Core.Settings;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Server.Kestrel.Core;
using Microsoft.Extensions.DependencyInjection;
using Terminal.Gui.Drawing;
using Terminal.Gui.Views;

namespace ScopeZero.Tests;

/// <summary>Tests shared feature utility behavior.</summary>
public class FeatureTests
{
    private readonly IPortScanner _ports = new PortScanner();
    private readonly IHttpProbeService _http = new HttpProbeService();
    private readonly ILogReader _logs = new LogReader();

    [Fact]
    public void DependencyInjection_ResolvesAndDisposesEveryFeatureView()
    {
        var directory = Path.Combine(Path.GetTempPath(), Path.GetRandomFileName());
        using var window = new Window();
        using var host = new FrameView();
        var registrations = new ServiceCollection();
        var features = ServiceRegistration.AddServices(registrations, window, host, action => action());
        registrations.AddSingleton<IPluginHost>(_ => new PluginHost(Path.Combine(directory, "plugins")));
        registrations.AddSingleton(_ => new SettingsStore(directory));
        registrations.AddSingleton(_ => new AppearanceController(window, host, directory));
        using var provider = registrations.BuildServiceProvider(new ServiceProviderOptions { ValidateOnBuild = true, ValidateScopes = true });
        var names = new List<string>();

        foreach (var feature in features)
        {
            using var scope = provider.CreateScope();
            var view = feature(scope.ServiceProvider);
            var disposed = false;
            view.Disposing += (_, _) => disposed = true;
            names.Add(view.FeatureName);
            scope.Dispose();
            Assert.True(disposed);
        }

        Assert.Equal(
            ["HTTP client", "DNS lookup", "TLS certificate", "Port scan", "Service discovery", "Ping / traceroute",
             "Log viewer", "Processes", "Health monitor", "Decoders", "Intercepting proxy", "Plugins", "Assessment",
             "Help", "Themes"], names);
    }

    [Fact]
    public void DependencyInjection_SharesPluginHostButScopesProcessSampler()
    {
        using var window = new Window();
        using var host = new FrameView();
        var registrations = new ServiceCollection();
        ServiceRegistration.AddServices(registrations, window, host, action => action());
        using var provider = registrations.BuildServiceProvider(new ServiceProviderOptions { ValidateOnBuild = true, ValidateScopes = true });
        using var first = provider.CreateScope();
        using var second = provider.CreateScope();

        Assert.Same(first.ServiceProvider.GetRequiredService<IPluginHost>(), second.ServiceProvider.GetRequiredService<IPluginHost>());
        var sampler = first.ServiceProvider.GetRequiredService<IProcessSampler>();
        Assert.Same(sampler, first.ServiceProvider.GetRequiredService<IProcessSampler>());
        Assert.NotSame(sampler, second.ServiceProvider.GetRequiredService<IProcessSampler>());
        Assert.Throws<InvalidOperationException>(() => provider.GetRequiredService<IProcessSampler>());
    }

    [Fact]
    public void FeatureViews_UseTheirOwnDispatchers()
    {
        var firstQueue = new Queue<Action>();
        var secondQueue = new Queue<Action>();
        using var first = new DispatchTestView(firstQueue.Enqueue);
        using var second = new DispatchTestView(secondQueue.Enqueue);
        var firstRan = false;
        var secondRan = false;

        first.Run(() => firstRan = true);
        second.Run(() => secondRan = true);
        Assert.False(firstRan);
        Assert.False(secondRan);

        Assert.Single(firstQueue)();
        Assert.True(firstRan);
        Assert.False(secondRan);
        Assert.Single(secondQueue)();
        Assert.True(secondRan);
    }

    private sealed class DispatchTestView : FeatureView
    {
        public DispatchTestView(Action<Action> dispatch) : base(dispatch) { }

        public override string FeatureName => "Test";

        public void Run(Action action) => Invoke(action);
    }

    [Fact]
    public void ReadOnlyOutput_UsesReadableThemeColors()
    {
        using var view = new HelpView();
        var output = Assert.Single(view.SubViews);
        var normal = new Terminal.Gui.Drawing.Attribute(ColorName16.White, ColorName16.Black);
        var invisible = new Terminal.Gui.Drawing.Attribute(ColorName16.Gray, ColorName16.Gray);
        output.SetScheme(new Scheme { Normal = normal, ReadOnly = invisible });

        var actual = output.GetAttributeForRole(VisualRole.ReadOnly);

        Assert.Equal(normal, actual);
        Assert.NotEqual(actual.Foreground, actual.Background);
    }

    [Fact]
    public void Themes_ApplyToControlsAndPersistAcrossLaunches()
    {
        var directory = Path.Combine(Path.GetTempPath(), Path.GetRandomFileName());
        try
        {
            using var window = new Window();
            var list = new ListView();
            var host = new FrameView();
            var field = new TextField();
            using var help = new HelpView();
            window.Add(list, host);
            host.Add(field, help);
            var defaultNormal = window.GetAttributeForRole(VisualRole.Normal);
            var defaultBorder = window.Border.View!.GetScheme().Normal;
            var appearance = new AppearanceController(window, host, directory);

            appearance.Select(AppTheme.Matrix);

            var matrix = window.GetAttributeForRole(VisualRole.Normal);
            Assert.NotEqual(defaultNormal, matrix);
            Assert.Equal(matrix, list.GetAttributeForRole(VisualRole.Normal));
            Assert.Equal(matrix, host.GetAttributeForRole(VisualRole.Normal));
            Assert.Equal(matrix, field.GetScheme().Normal);
            Assert.Equal(matrix, Assert.Single(help.SubViews).GetAttributeForRole(VisualRole.ReadOnly));
            Assert.NotEqual(matrix, window.Border.View.GetScheme().Normal);

            using var nextWindow = new Window();
            using var nextHost = new FrameView();
            var restored = new AppearanceController(nextWindow, nextHost, directory);
            Assert.Equal(AppTheme.Matrix, restored.Current);
            Assert.Equal(matrix, nextWindow.GetAttributeForRole(VisualRole.Normal));

            restored.Select(AppTheme.RedTeam);
            Assert.NotEqual(matrix, nextWindow.GetAttributeForRole(VisualRole.Normal));
            restored.Select(AppTheme.Default);
            Assert.NotEqual(defaultNormal, nextWindow.GetAttributeForRole(VisualRole.Normal));
            Assert.NotEqual(defaultBorder, nextWindow.Border.View!.GetScheme().Normal);
            Assert.Equal(new Color(0, 18, 24), nextWindow.GetScheme().Normal.Background);
        }
        finally
        {
            if (Directory.Exists(directory)) Directory.Delete(directory, true);
        }
    }

    [Theory]
    [InlineData("{bad json")]
    [InlineData("{\"Theme\":\"Unknown\"}")]
    [InlineData("{}")]
    public void Themes_ReportInvalidSavedSettings(string content)
    {
        var directory = Path.Combine(Path.GetTempPath(), Path.GetRandomFileName());
        Directory.CreateDirectory(directory);
        try
        {
            File.WriteAllText(Path.Combine(directory, "appearance.json"), content);
            using var window = new Window { Title = "Test" };
            using var host = new FrameView();
            var appearance = new AppearanceController(window, host, directory);

            Assert.Equal(AppTheme.Default, appearance.Current);
            Assert.Contains("Could not load theme settings", appearance.Warning);
            Assert.Contains("theme settings error", window.Title);
            appearance.Select(AppTheme.RedTeam);
            Assert.Null(appearance.Warning);
            Assert.Equal("Test", window.Title);
        }
        finally
        {
            Directory.Delete(directory, true);
        }
    }

    [Fact]
    public void Themes_DoNotChangeWhenSavingFails()
    {
        var path = Path.GetTempFileName();
        try
        {
            using var window = new Window();
            using var host = new FrameView();
            var appearance = new AppearanceController(window, host, path);
            var original = window.GetAttributeForRole(VisualRole.Normal);

            Assert.ThrowsAny<IOException>(() => appearance.Select(AppTheme.Matrix));
            Assert.Equal(AppTheme.Default, appearance.Current);
            Assert.Equal(original, window.GetAttributeForRole(VisualRole.Normal));
        }
        finally
        {
            File.Delete(path);
        }
    }

    [Theory]
    [InlineData(AppTheme.Default)]
    [InlineData(AppTheme.Matrix)]
    [InlineData(AppTheme.RedTeam)]
    public void Themes_KeepTextAndSelectionsReadable(AppTheme theme)
    {
        var directory = Path.Combine(Path.GetTempPath(), Path.GetRandomFileName());
        try
        {
            using var window = new Window();
            using var host = new FrameView();
            var appearance = new AppearanceController(window, host, directory);
            appearance.Select(theme);
            var scheme = window.GetScheme();

            foreach (var attribute in new[] { scheme.Normal, scheme.HotNormal, scheme.Focus, scheme.Editable, scheme.ReadOnly, window.Border.View!.GetScheme().Normal })
            {
                Assert.True(Contrast(attribute.Foreground, attribute.Background) >= 4.5,
                    $"Insufficient contrast for {theme}: {attribute}.");
            }
        }
        finally
        {
            if (Directory.Exists(directory)) Directory.Delete(directory, true);
        }
    }

    private static double Contrast(Color first, Color second)
    {
        static double Luminance(Color color)
        {
            static double Linear(byte value)
            {
                var channel = value / 255.0;
                return channel <= 0.04045 ? channel / 12.92 : Math.Pow((channel + 0.055) / 1.055, 2.4);
            }

            return (0.2126 * Linear(color.R)) + (0.7152 * Linear(color.G)) + (0.0722 * Linear(color.B));
        }

        var a = Luminance(first);
        var b = Luminance(second);
        return (Math.Max(a, b) + 0.05) / (Math.Min(a, b) + 0.05);
    }

    [Fact]
    public void Base64_RoundTrips()
    {
        Assert.Equal("hello", Codecs.Base64Decode(Codecs.Base64Encode("hello")));
    }

    [Fact]
    public void Jwt_DecodesAndReportsExpiry()
    {
        static string B64(string s) => Convert.ToBase64String(Encoding.UTF8.GetBytes(s)).TrimEnd('=').Replace('+', '-').Replace('/', '_');
        var token = $"{B64("{\"alg\":\"none\"}")}.{B64("{\"sub\":\"x\",\"exp\":1000}")}.sig";

        var jwt = Codecs.DecodeJwt(token, DateTimeOffset.FromUnixTimeSeconds(2000));

        Assert.True(jwt.Expired);
        Assert.Contains("\"sub\"", jwt.Payload);
    }

    [Fact]
    public void Jwt_RejectsMalformed() => Assert.Throws<FormatException>(() => Codecs.DecodeJwt("abc"));

    [Fact]
    public void ParsePorts_HandlesRangesAndLists()
    {
        Assert.Equal([22, 80, 81, 82], _ports.ParsePorts("22, 80-82"));
        Assert.Throws<FormatException>(() => _ports.ParsePorts("70000"));
    }

    [Fact]
    public async Task PortScan_FindsOpenLoopbackPort()
    {
        using var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        var open = ((IPEndPoint)listener.LocalEndpoint).Port;

        var results = await _ports.ScanAsync("127.0.0.1", [open], PortScanOptions.Default);

        Assert.True(Assert.Single(results).Open);
    }

    [Fact]
    public async Task PortScan_ReportsRefusedPortAsClosedWithoutOsRetries()
    {
        var closed = FreePort();

        var result = Assert.Single(await _ports.ScanAsync("127.0.0.1", [closed], PortScanOptions.Default));

        Assert.Equal(PortState.Closed, result.State);
        Assert.Equal(1, result.Attempts);
        Assert.True(result.Elapsed < TimeSpan.FromSeconds(1), $"Took {result.Elapsed}");
    }

    [Fact]
    public async Task PortScan_RetriesUnansweredPortThenReportsFiltered()
    {
        var timing = TimingProfile.Insane with { InitialTimeout = TimeSpan.FromMilliseconds(100), MaxTimeout = TimeSpan.FromMilliseconds(100) };

        // 192.0.2.0/24 is reserved for documentation (RFC 5737) and is never answered.
        var result = Assert.Single(await _ports.ScanAsync("192.0.2.1", [80], new PortScanOptions(timing)));

        Assert.Equal(PortState.Filtered, result.State);
        Assert.InRange(result.Attempts, 1, 2);
    }

    [Fact]
    public async Task PortScan_ReportsReplyBeforeNextPacedProbeStarts()
    {
        var closed = FreePort();
        using var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        var open = ((IPEndPoint)listener.LocalEndpoint).Port;
        var timing = TimingProfile.Normal with { ScanDelay = TimeSpan.FromSeconds(1) };
        var clock = System.Diagnostics.Stopwatch.StartNew();
        TimeSpan? firstReported = null;
        var progress = new SyncProgress(r =>
        {
            if (r.Port == closed)
            {
                firstReported = clock.Elapsed;
            }
        });
        var accepted = Task.Run(async () =>
        {
            using var client = await listener.AcceptTcpClientAsync();
            return clock.Elapsed;
        });

        await _ports.ScanAsync("127.0.0.1", [closed, open], new PortScanOptions(timing, RandomizeOrder: false), progress);

        Assert.NotNull(firstReported);
        var secondStarted = await accepted;
        Assert.True(firstReported < secondStarted - TimeSpan.FromMilliseconds(500), $"Reported at {firstReported}, second probe accepted at {secondStarted}");
    }

    [Fact]
    public void AdaptiveTiming_DerivesTimeoutFromRoundTripTimes()
    {
        var timing = new AdaptiveTiming(TimingProfile.Normal);
        Assert.Equal(TimeSpan.FromSeconds(1), timing.Timeout);

        timing.OnReply(TimeSpan.FromMilliseconds(300), 0);

        Assert.Equal(TimeSpan.FromMilliseconds(900), timing.Timeout);
        for (var i = 0; i < 50; i++)
        {
            timing.OnReply(TimeSpan.FromMilliseconds(5), 0);
        }

        Assert.Equal(TimingProfile.Normal.MinTimeout, timing.Timeout);
    }

    [Fact]
    public void AdaptiveTiming_GrowsWindowAndBacksOffWhenRetriesAreAnswered()
    {
        var now = TimeSpan.Zero;
        var timing = new AdaptiveTiming(TimingProfile.Normal, () => now);
        Assert.Equal(10, timing.Window);
        Assert.Equal(1, timing.AllowedRetries);

        for (var i = 0; i < 10; i++)
        {
            timing.OnReply(TimeSpan.FromMilliseconds(10), 0);
        }

        Assert.Equal(20, timing.Window);
        timing.OnReply(TimeSpan.FromMilliseconds(10), 1);
        Assert.Equal(10, timing.Window);
        Assert.Equal(2, timing.AllowedRetries);

        timing.OnReply(TimeSpan.FromMilliseconds(10), 1);
        Assert.Equal(10, timing.Window);
        now = TimeSpan.FromSeconds(5);
        timing.OnReply(TimeSpan.FromMilliseconds(10), 1);
        Assert.Equal(5, timing.Window);
    }

    [Fact]
    public async Task ScanPacer_EnforcesDelayBetweenProbes()
    {
        var pacer = new ScanPacer(TimeSpan.FromMilliseconds(50), TimeSpan.Zero);
        var sw = System.Diagnostics.Stopwatch.StartNew();

        for (var i = 0; i < 4; i++)
        {
            await pacer.WaitAsync(CancellationToken.None);
        }

        Assert.True(sw.Elapsed >= TimeSpan.FromMilliseconds(140), $"Took {sw.Elapsed}");
    }

    [Theory]
    [InlineData("T4", "T4 aggressive")]
    [InlineData("0", "T0 paranoid")]
    [InlineData("Sneaky", "T1 sneaky")]
    public void TimingProfile_ParsesLevelsAndNames(string text, string expected) =>
        Assert.Equal(expected, TimingProfile.Parse(text).Name);

    [Fact]
    public void PortScanView_AppliesOverridesToPreset()
    {
        var options = PortScanView.ReadOptions("T3", "50", "auto", "", "20", "3", "200", "n");

        Assert.False(options.RandomizeOrder);
        Assert.Equal(TimingProfile.Normal with
        {
            MaxParallelism = 50,
            MaxJitter = TimeSpan.FromMilliseconds(20),
            MaxRetries = 3,
            MaxTimeout = TimeSpan.FromMilliseconds(200),
            InitialTimeout = TimeSpan.FromMilliseconds(200),
        }, options.Timing);
        Assert.Throws<FormatException>(() => PortScanView.ReadOptions("T9", "auto", "auto", "auto", "auto", "auto", "auto", "y"));
        Assert.Throws<FormatException>(() => PortScanView.ReadOptions("T3", "0", "auto", "auto", "auto", "auto", "auto", "y"));
    }

    [Fact]
    public async Task Http_FollowsRedirectsAndCapturesChain()
    {
        using var server = new HttpListener();
        var port = FreePort();
        server.Prefixes.Add($"http://127.0.0.1:{port}/");
        server.Start();
        _ = Task.Run(async () =>
        {
            for (var i = 0; i < 2; i++)
            {
                var ctx = await server.GetContextAsync();
                if (ctx.Request.Url!.AbsolutePath == "/a")
                {
                    ctx.Response.StatusCode = 302;
                    ctx.Response.RedirectLocation = "/b";
                }
                else
                {
                    await ctx.Response.OutputStream.WriteAsync("done"u8.ToArray());
                }

                ctx.Response.Close();
            }
        });

        var result = await _http.SendAsync(new HttpProbeRequest($"http://127.0.0.1:{port}/a"));

        Assert.Null(result.Error);
        Assert.Equal([302, 200], result.Hops.Select(h => h.StatusCode));
        Assert.All(result.Hops, hop => Assert.Equal(HttpVersion.Version11, hop.ProtocolVersion));
        Assert.Equal("done", result.Body);
    }

    [Fact]
    public async Task Http_ReportsInvalidUrl()
    {
        var result = await _http.SendAsync(new HttpProbeRequest("nope"));
        Assert.NotNull(result.Error);
    }

    [Theory]
    [InlineData(HttpProtocols.Http1, 1, 1)]
    [InlineData(HttpProtocols.Http2, 2, 0)]
    public async Task Http_ReportsNegotiatedHttpsVersion(HttpProtocols protocols, int major, int minor)
    {
        using var key = RSA.Create(2048);
        var certificateRequest = new CertificateRequest("CN=localhost", key, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        var names = new SubjectAlternativeNameBuilder();
        names.AddIpAddress(IPAddress.Loopback);
        certificateRequest.CertificateExtensions.Add(names.Build());
        using var created = certificateRequest.CreateSelfSigned(DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddDays(1));
        using var certificate = X509CertificateLoader.LoadPkcs12(created.Export(X509ContentType.Pkcs12), null);
        var builder = WebApplication.CreateSlimBuilder();
        builder.WebHost.ConfigureKestrel(options => options.Listen(IPAddress.Loopback, 0, listen =>
        {
            listen.Protocols = protocols;
            listen.UseHttps(certificate);
        }));
        await using var app = builder.Build();
        app.MapGet("/", () => "ok");
        await app.StartAsync();

        var result = await _http.SendAsync(new HttpProbeRequest(Assert.Single(app.Urls), IgnoreCertificateErrors: true));

        Assert.Null(result.Error);
        Assert.Equal(new Version(major, minor), Assert.Single(result.Hops).ProtocolVersion);
        Assert.Equal("ok", result.Body);
    }

    [Fact]
    public async Task Http_PreservesSemicolonsInCustomHeaders()
    {
        using var server = new HttpListener();
        var port = FreePort();
        server.Prefixes.Add($"http://127.0.0.1:{port}/");
        server.Start();
        var received = Task.Run(async () =>
        {
            var context = await server.GetContextAsync();
            var userAgent = context.Request.Headers["User-Agent"];
            var cookie = context.Request.Headers["Cookie"];
            context.Response.Close();
            return (userAgent, cookie);
        });

        var headers = _http.ParseHeaders("User-Agent: Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:162.0); Cookie: a=1; b=2; Accept: */*");
        var result = await _http.SendAsync(new HttpProbeRequest($"http://127.0.0.1:{port}/", Headers: headers));

        Assert.Null(result.Error);
        var (userAgent, cookie) = await received;
        Assert.Equal("Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:162.0)", userAgent);
        Assert.Equal("a=1; b=2", cookie);
    }

    [Theory]
    [InlineData("User-Agent: Mozilla/5.0 (Windows NT 10.0; rv:162.0) Firefox/162.0; Accept: */*", "Mozilla/5.0 (Windows NT 10.0; rv:162.0) Firefox/162.0")]
    [InlineData("User-Agent: agent (outer (inner; rv:162) end); Accept: */*", "agent (outer (inner; rv:162) end)")]
    [InlineData("User-Agent: agent (escaped \\); rv:162); Accept: */*", "agent (escaped \\); rv:162)")]
    [InlineData("User-Agent: \"quoted; rv:162\"; Accept: */*", "\"quoted; rv:162\"")]
    [InlineData("User-Agent: \"quoted \\\"; rv:162\"; Accept: */*", "\"quoted \\\"; rv:162\"")]
    public void Http_ParsesHeaderSeparatorsOutsideQuotesAndComments(string input, string expected)
    {
        var headers = _http.ParseHeaders(input);

        Assert.Equal(2, headers.Count);
        Assert.Equal(expected, headers["User-Agent"]);
        Assert.Equal("*/*", headers["Accept"]);
        Assert.False(headers.ContainsKey("rv"));
    }

    [Fact]
    public void Http_ParsesNewlinesAndCookies()
    {
        var headers = _http.ParseHeaders("Cookie: a=1; b=2\r\nAccept: */*; X-Test: value");

        Assert.Equal(3, headers.Count);
        Assert.Equal("a=1; b=2", headers["Cookie"]);
        Assert.Equal("*/*", headers["Accept"]);
        Assert.Equal("value", headers["X-Test"]);
    }

    [Fact]
    public void LogFilter_SupportsTextRegexAndInvert()
    {
        Assert.True(new LogFilter("error", false).Matches("An ERROR occurred"));
        Assert.True(new LogFilter(@"\d{3}", true).Matches("code 404"));
        Assert.False(new LogFilter("debug", false, invert: true).Matches("debug line"));
    }

    [Fact]
    public async Task LogReader_ReadsTailAndAppended()
    {
        var path = Path.GetTempFileName();
        try
        {
            await File.WriteAllLinesAsync(path, ["1", "2", "3", "4"]);
            var (tail, offset) = await _logs.ReadTailAsync(path, 2);
            Assert.Equal(["3", "4"], tail);

            await File.AppendAllLinesAsync(path, ["5"]);
            var (added, _) = await _logs.ReadAppendedAsync(path, offset);
            Assert.Equal(["5"], added);
        }
        finally
        {
            File.Delete(path);
        }
    }

    [Theory]
    [InlineData("example.com", 443, "example.com", 443)]
    [InlineData("example.com:8443", 443, "example.com", 8443)]
    [InlineData("https://example.com/x", 0, "example.com", 443)]
    [InlineData("[::1]:80", 443, "::1", 80)]
    public void HostTarget_Parses(string input, int defaultPort, string host, int port)
    {
        Assert.True(HostTarget.TryParse(input, defaultPort, out var h, out var p));
        Assert.Equal((host, port), (h, p));
    }

    [Fact]
    public void SettingsStore_RoundTripsAndDefaultsOnMissing()
    {
        var dir = Path.Combine(Path.GetTempPath(), Path.GetRandomFileName());
        var store = new SettingsStore(dir);
        Assert.Equal("", store.Load<Sample>("s").Name);
        store.Save("s", new Sample { Name = "x" });
        Assert.Equal("x", store.Load<Sample>("s").Name);
        Directory.Delete(dir, true);
    }

    private static int FreePort()
    {
        using var l = new TcpListener(IPAddress.Loopback, 0);
        l.Start();
        return ((IPEndPoint)l.LocalEndpoint).Port;
    }

    private sealed class SyncProgress(Action<PortResult> report) : IProgress<PortResult>
    {
        public void Report(PortResult value) => report(value);
    }

    private sealed class Sample
    {
        public string Name { get; set; } = "";
    }
}

public sealed class AssessmentReportTests
{
    private static readonly ScopeZero.App.Features.Assessment.AssessmentRun Run = new()
    {
        AssessmentName = "a",
        Findings = [new() { Target = "h", Check = "c", Severity = "Low", Summary = "x,\"y\"", Evidence = "l1\nl2|p" }],
    };

    [Fact]
    public void Csv_QuotesSpecialCharacters() =>
        Assert.Contains("h,c,Low,\"x,\"\"y\"\"\",\"l1\nl2|p\"", new ScopeZero.App.Features.Assessment.AssessmentCsvReport().Render(Run));

    [Fact]
    public void Markdown_EscapesPipesAndNewlines() =>
        Assert.Contains("| Low | h | c | x,\"y\" | l1<br>l2\\|p |", new ScopeZero.App.Features.Assessment.AssessmentMarkdownReport().Render(Run));
}
