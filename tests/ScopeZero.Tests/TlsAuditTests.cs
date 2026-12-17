using System.Net;
using System.Net.Security;
using System.Net.Sockets;
using System.Security.Authentication;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using ScopeZero.App.Features.Tls;
using ScopeZero.Core.Security;

namespace ScopeZero.Tests;

/// <summary>Tests TLS configuration auditing and its analysis rules.</summary>
public sealed class TlsAuditTests
{
    [Fact]
    public void Analyzer_FlagsLegacyProtocolsWeakCiphersKeysAndSignatures()
    {
        var chain = new List<TlsCertInfo>
        {
            Cert("CN=leaf", "CN=intermediate", "sha256RSA", "RSA", 1024),
            Cert("CN=intermediate", "CN=root", "sha1RSA", "RSA", 2048),
            Cert("CN=root", "CN=root", "sha1RSA", "RSA", 2048),
        };
        List<TlsProtocolProbe> probes =
        [
            new(TlsProtocolNames.Tls10, true, "TLS_RSA_WITH_AES_128_CBC_SHA", null),
            new(TlsProtocolNames.Tls11, false, null, "handshake failed"),
            new(TlsProtocolNames.Tls12, true, "TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA256", null),
            new(TlsProtocolNames.Tls13, false, null, "handshake failed"),
        ];

        var findings = new TlsConfigurationAnalyzer()
            .Analyze(new TlsInspection("Tls12", null, chain, [], null), probes)
            .ToDictionary(f => f.Key);

        Assert.Equal(FindingSeverity.Medium, findings["tls:protocol:TLS 1.0"].Severity);
        Assert.DoesNotContain("tls:protocol:TLS 1.1", findings.Keys);
        Assert.Equal(FindingSeverity.Info, findings["tls:protocol:TLS 1.3"].Severity);
        Assert.Equal(FindingSeverity.Medium, findings["tls:cipher:TLS_RSA_WITH_AES_128_CBC_SHA"].Severity);
        Assert.Equal(FindingSeverity.Low, findings["tls:cipher:TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA256"].Severity);
        Assert.Equal(FindingSeverity.High, findings["tls:key"].Severity);
        Assert.Contains("tls:signature:CN=intermediate", findings.Keys);
        Assert.DoesNotContain("tls:signature:CN=root", findings.Keys);
    }

    [Fact]
    public void Analyzer_ChecksWholeChainAndStaticKeyExchange()
    {
        var chain = new List<TlsCertInfo>
        {
            Cert("CN=leaf", "CN=ca", "sha256RSA", "RSA", 2048),
            Cert("CN=ca", "CN=ca", "sha256RSA", "RSA", 1024),
        };
        List<TlsProtocolProbe> probes = [new(TlsProtocolNames.Tls12, true, "TLS_ECDH_RSA_WITH_AES_128_GCM_SHA256", null)];

        var findings = new TlsConfigurationAnalyzer()
            .Analyze(new TlsInspection("Tls12", null, chain, [], null), probes)
            .ToDictionary(f => f.Key);

        Assert.DoesNotContain("tls:key", findings.Keys);
        Assert.Equal(FindingSeverity.High, findings["tls:key:CN=ca"].Severity);
        var cipher = findings["tls:cipher:TLS_ECDH_RSA_WITH_AES_128_GCM_SHA256"];
        Assert.Equal(FindingSeverity.Medium, cipher.Severity);
        Assert.DoesNotContain("uses RSA key exchange", cipher.Evidence);
    }

    [Theory]
    [InlineData("Tls13", false, null)]
    [InlineData("", true, FindingSeverity.Info)]
    [InlineData("", false, FindingSeverity.High)]
    public void Analyzer_UsesDefaultHandshakeAndInconclusiveProbes(string defaultProtocol, bool inconclusive, FindingSeverity? expected)
    {
        List<TlsProtocolProbe> probes =
        [
            new(TlsProtocolNames.Tls12, false, null, "timed out", inconclusive),
            new(TlsProtocolNames.Tls13, false, null, "rejected"),
        ];
        var inspection = new TlsInspection(defaultProtocol, null, [], [], defaultProtocol.Length > 0 ? null : "rejected");

        var findings = new TlsConfigurationAnalyzer().Analyze(inspection, probes);

        Assert.Equal(expected, findings.SingleOrDefault(f => f.Key == "tls:protocol:modern")?.Severity);
        if (defaultProtocol == "Tls13")
        {
            Assert.DoesNotContain(findings, f => f.Key == "tls:protocol:TLS 1.3");
        }
    }

    [Fact]
    public async Task Auditor_ProbesLegacyVersionsWhenDefaultHandshakeIsRejected()
    {
        var chain = new List<TlsCertInfo> { Cert("CN=legacy", "CN=ca", "sha256RSA", "RSA", 2048) };
#pragma warning disable SYSLIB0039 // Simulates a server that only accepts TLS 1.0.
        var inspector = new FakeInspector(protocols => protocols == SslProtocols.Tls
            ? new TlsInspection("Tls", "TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA", chain, [], null)
            : new TlsInspection(string.Empty, null, [], [], "handshake failed") { Failure = TlsFailureKind.Rejected });
#pragma warning restore SYSLIB0039

        var result = await new TlsConfigurationAuditor(inspector, new TlsConfigurationAnalyzer()).AuditAsync("legacy.example", 443);

        Assert.Equal(4, result.Protocols.Count);
        Assert.Same(chain, result.Inspection.Chain);
        Assert.Contains(result.Findings, f => f.Key == "tls:protocol:TLS 1.0");
        Assert.Equal(FindingSeverity.High, Assert.Single(result.Findings, f => f.Key == "tls:protocol:modern").Severity);
    }

    [Fact]
    public async Task Auditor_ProbesEachVersionAgainstRealServer()
    {
        using var cert = CreateServerCertificate();
        using var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        using var stop = new CancellationTokenSource(TimeSpan.FromSeconds(30));
        var server = ServeAsync(listener, cert, SslProtocols.Tls12, stop.Token);
        var port = ((IPEndPoint)listener.LocalEndpoint).Port;

        var result = await new TlsConfigurationAuditor(new TlsInspector(), new TlsConfigurationAnalyzer())
            .AuditAsync("127.0.0.1", port, stop.Token);
        await stop.CancelAsync();
        await server;

        Assert.Null(result.Inspection.Error);
        Assert.Equal(256, result.Inspection.Chain[0].KeySize);
        var probes = result.Protocols.ToDictionary(p => p.Protocol);
        Assert.True(probes[TlsProtocolNames.Tls12].Accepted);
        Assert.NotNull(probes[TlsProtocolNames.Tls12].CipherSuite);
        Assert.False(probes[TlsProtocolNames.Tls13].Accepted);
        Assert.False(probes[TlsProtocolNames.Tls10].Accepted);
        Assert.Contains(result.Findings, f => f.Key == "tls:protocol:TLS 1.3");
    }

    [Fact]
    public async Task Auditor_SkipsProbesWhenEndpointIsUnreachable()
    {
        using var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        var port = ((IPEndPoint)listener.LocalEndpoint).Port;
        listener.Stop();

        var result = await new TlsConfigurationAuditor(new TlsInspector(), new TlsConfigurationAnalyzer()).AuditAsync("127.0.0.1", port);

        Assert.NotNull(result.Inspection.Error);
        Assert.Empty(result.Protocols);
        Assert.Empty(result.Findings);
    }

    private sealed class FakeInspector(Func<SslProtocols, TlsInspection> inspect) : ITlsInspector
    {
        public Task<TlsInspection> InspectAsync(string host, int port, CancellationToken ct = default) =>
            InspectAsync(host, port, SslProtocols.None, ct);

        public Task<TlsInspection> InspectAsync(string host, int port, SslProtocols protocols, CancellationToken ct = default) =>
            Task.FromResult(inspect(protocols));
    }

    private static TlsCertInfo Cert(string subject, string issuer, string signature, string keyAlgorithm, int keySize) =>
        new(subject, issuer, DateTime.UtcNow.AddDays(-1), DateTime.UtcNow.AddDays(90), subject, signature, [])
        {
            KeyAlgorithm = keyAlgorithm,
            KeySize = keySize,
        };

    private static X509Certificate2 CreateServerCertificate()
    {
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var request = new CertificateRequest("CN=localhost", key, HashAlgorithmName.SHA256);
        using var cert = request.CreateSelfSigned(DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddDays(1));

        // Linux SslStream needs a certificate whose private key is not ephemeral.
        return X509CertificateLoader.LoadPkcs12(cert.Export(X509ContentType.Pfx), null);
    }

    private static async Task ServeAsync(TcpListener listener, X509Certificate2 cert, SslProtocols protocols, CancellationToken ct)
    {
        try
        {
            while (!ct.IsCancellationRequested)
            {
                using var client = await listener.AcceptTcpClientAsync(ct);
                await using var ssl = new SslStream(client.GetStream());
                try
                {
                    await ssl.AuthenticateAsServerAsync(new SslServerAuthenticationOptions
                    {
                        ServerCertificate = cert,
                        EnabledSslProtocols = protocols,
                    }, ct);
                }
                catch (Exception ex) when (ex is AuthenticationException or IOException)
                {
                    // Expected for protocol versions the server does not accept.
                }
            }
        }
        catch (OperationCanceledException)
        {
        }
    }
}
