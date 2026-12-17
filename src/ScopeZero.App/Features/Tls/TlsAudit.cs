using ScopeZero.Core.Security;

namespace ScopeZero.App.Features.Tls;

/// <summary>Outcome of a handshake restricted to a single TLS protocol version.</summary>
/// <param name="Protocol">Display name of the protocol version, for example "TLS 1.2".</param>
/// <param name="Accepted">Whether the handshake completed with only this version enabled.</param>
/// <param name="CipherSuite">The cipher suite the server chose, when accepted.</param>
/// <param name="Error">Why the handshake failed, when not accepted.</param>
/// <param name="Inconclusive">Whether a failure was caused by the network or the local machine rather than the server refusing the version.</param>
public sealed record TlsProtocolProbe(string Protocol, bool Accepted, string? CipherSuite, string? Error, bool Inconclusive = false);

/// <summary>Result of auditing the TLS configuration of one endpoint.</summary>
/// <param name="Host">Audited host name or address.</param>
/// <param name="Port">Audited TCP port.</param>
/// <param name="Inspection">Default handshake details, including the certificate chain.</param>
/// <param name="Protocols">Per-version handshake outcomes.</param>
/// <param name="Findings">Configuration weaknesses found.</param>
public sealed record TlsAuditResult(
    string Host,
    int Port,
    TlsInspection Inspection,
    IReadOnlyList<TlsProtocolProbe> Protocols,
    IReadOnlyList<SecurityFinding> Findings);
