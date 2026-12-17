using System.Security.Authentication;

namespace ScopeZero.App.Features.Tls;

/// <summary>Probes each TLS protocol version separately and delegates evaluation to an analyzer.</summary>
internal sealed class TlsConfigurationAuditor(ITlsInspector inspector, ITlsConfigurationAnalyzer analyzer) : ITlsConfigurationAuditor
{
#pragma warning disable SYSLIB0039 // Legacy versions are requested on purpose to detect servers that still accept them.
    private static readonly (string Name, SslProtocols Protocol)[] Versions =
    [
        (TlsProtocolNames.Tls10, SslProtocols.Tls),
        (TlsProtocolNames.Tls11, SslProtocols.Tls11),
        (TlsProtocolNames.Tls12, SslProtocols.Tls12),
        (TlsProtocolNames.Tls13, SslProtocols.Tls13),
    ];
#pragma warning restore SYSLIB0039

    /// <inheritdoc />
    public async Task<TlsAuditResult> AuditAsync(string host, int port, CancellationToken ct = default)
    {
        var inspection = await inspector.InspectAsync(host, port, ct).ConfigureAwait(false);

        // A rejected default offer can still be a legacy-only server, so only a failed connection ends the audit.
        if (inspection.Failure == TlsFailureKind.Unreachable)
        {
            return new TlsAuditResult(host, port, inspection, [], []);
        }

        var probes = new List<TlsProtocolProbe>(Versions.Length);
        foreach (var (name, protocol) in Versions)
        {
            ct.ThrowIfCancellationRequested();
            var attempt = await ProbeAsync(host, port, protocol, ct).ConfigureAwait(false);
            if (attempt.Error is null)
            {
                probes.Add(new TlsProtocolProbe(name, true, attempt.CipherSuite, null));
                if (inspection.Error is not null)
                {
                    inspection = attempt;
                }
            }
            else
            {
                probes.Add(new TlsProtocolProbe(name, false, null, attempt.Error,
                    attempt.Failure is not TlsFailureKind.Rejected));
            }
        }

        return new TlsAuditResult(host, port, inspection, probes, analyzer.Analyze(inspection, probes));
    }

    private async Task<TlsInspection> ProbeAsync(string host, int port, SslProtocols protocol, CancellationToken ct)
    {
        try
        {
            return await inspector.InspectAsync(host, port, protocol, ct).ConfigureAwait(false);
        }
        catch (Exception ex) when (ex is PlatformNotSupportedException or NotSupportedException or ArgumentException)
        {
            // The local TLS library may refuse to offer a version at all.
            return new TlsInspection(string.Empty, null, [], [], $"Not supported by this machine: {ex.Message}")
            {
                Failure = TlsFailureKind.NotSupportedLocally,
            };
        }
    }
}
