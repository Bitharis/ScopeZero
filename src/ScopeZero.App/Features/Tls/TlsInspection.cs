namespace ScopeZero.App.Features.Tls;

/// <summary>Contains displayed TLS certificate information.</summary>
public sealed record TlsCertInfo(
    string Subject, string Issuer, DateTime NotBefore, DateTime NotAfter, string Thumbprint,
    string SignatureAlgorithm, IReadOnlyList<string> SubjectAltNames)
{
    /// <summary>Calculates whole days remaining before certificate expiry.</summary>
    public int DaysUntilExpiry(DateTime utcNow) => (int)Math.Floor((NotAfter.ToUniversalTime() - utcNow).TotalDays);
}

/// <summary>Contains the negotiated TLS details and reported certificate policy errors.</summary>
public sealed record TlsInspection(
    string Protocol,
    string? CipherSuite,
    IReadOnlyList<TlsCertInfo> Chain,
    IReadOnlyList<string> PolicyErrors,
    string? Error);
