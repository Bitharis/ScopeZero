namespace ScopeZero.App.Features.Tls;

/// <summary>Connects to TLS endpoints and collects protocol and certificate details.</summary>
public interface ITlsInspector
{
    /// <summary>Inspects the TLS connection to a host and port.</summary>
    Task<TlsInspection> InspectAsync(string host, int port, CancellationToken ct = default);
}
