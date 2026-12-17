using System.Security.Authentication;

namespace ScopeZero.App.Features.Tls;

/// <summary>Connects to TLS endpoints and collects protocol and certificate details.</summary>
public interface ITlsInspector
{
    /// <summary>Inspects the TLS connection to a host and port using the system default protocol versions.</summary>
    Task<TlsInspection> InspectAsync(string host, int port, CancellationToken ct = default);

    /// <summary>Inspects the TLS connection to a host and port, offering only the given protocol versions.</summary>
    Task<TlsInspection> InspectAsync(string host, int port, SslProtocols protocols, CancellationToken ct = default);
}
