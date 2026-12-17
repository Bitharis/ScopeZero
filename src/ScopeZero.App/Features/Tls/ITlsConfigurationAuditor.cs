namespace ScopeZero.App.Features.Tls;

/// <summary>Probes which TLS protocol versions and cipher suites an endpoint accepts and reports weaknesses.</summary>
public interface ITlsConfigurationAuditor
{
    /// <summary>Performs a default handshake plus one handshake per protocol version and analyzes the outcome.</summary>
    Task<TlsAuditResult> AuditAsync(string host, int port, CancellationToken ct = default);
}
