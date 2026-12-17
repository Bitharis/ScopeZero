using ScopeZero.Core.Security;

namespace ScopeZero.App.Features.Tls;

/// <summary>Evaluates collected TLS handshake data against configuration best practices without network access.</summary>
public interface ITlsConfigurationAnalyzer
{
    /// <summary>Returns findings for weak protocols, cipher suites, keys and certificate signatures.</summary>
    IReadOnlyList<SecurityFinding> Analyze(TlsInspection inspection, IReadOnlyList<TlsProtocolProbe> protocols);
}
