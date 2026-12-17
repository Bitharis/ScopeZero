namespace ScopeZero.App.Features.Tls;

/// <summary>Contains displayed TLS certificate information.</summary>
public sealed record TlsCertInfo(
    string Subject, string Issuer, DateTime NotBefore, DateTime NotAfter, string Thumbprint,
    string SignatureAlgorithm, IReadOnlyList<string> SubjectAltNames)
{
    /// <summary>Public key algorithm, for example "RSA" or "ECDSA".</summary>
    public string KeyAlgorithm { get; init; } = string.Empty;

    /// <summary>Public key size in bits, or 0 when unknown.</summary>
    public int KeySize { get; init; }

    /// <summary>Whether the certificate is issued by its own subject, as trust anchors are.</summary>
    public bool IsSelfIssued => string.Equals(Subject, Issuer, StringComparison.Ordinal);

    /// <summary>Calculates whole days remaining before certificate expiry.</summary>
    public int DaysUntilExpiry(DateTime utcNow) => (int)Math.Floor((NotAfter.ToUniversalTime() - utcNow).TotalDays);
}

/// <summary>Why a TLS inspection did not complete a handshake.</summary>
public enum TlsFailureKind
{
    /// <summary>The handshake completed.</summary>
    None,

    /// <summary>No TCP connection could be established.</summary>
    Unreachable,

    /// <summary>The connection or handshake did not finish in time.</summary>
    Timeout,

    /// <summary>The server refused or aborted the handshake.</summary>
    Rejected,

    /// <summary>The local TLS library cannot offer the requested protocol version.</summary>
    NotSupportedLocally,
}

/// <summary>Contains the negotiated TLS details and reported certificate policy errors.</summary>
public sealed record TlsInspection(
    string Protocol,
    string? CipherSuite,
    IReadOnlyList<TlsCertInfo> Chain,
    IReadOnlyList<string> PolicyErrors,
    string? Error)
{
    /// <summary>Classifies <see cref="Error"/>; <see cref="TlsFailureKind.None"/> when the handshake completed.</summary>
    public TlsFailureKind Failure { get; init; }
}
