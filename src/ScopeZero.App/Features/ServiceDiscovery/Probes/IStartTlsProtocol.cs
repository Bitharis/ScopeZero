namespace ScopeZero.App.Features.ServiceDiscovery;

/// <summary>Strategy that asks a specific plaintext protocol to switch to TLS.</summary>
public interface IStartTlsProtocol
{
    /// <summary>The service name, as returned by <see cref="IBannerAnalyzer.Identify"/>, this strategy handles.</summary>
    string Service { get; }

    /// <summary>Returns the TLS mode label once the peer agreed to upgrade, or null when TLS is not offered.</summary>
    Task<string?> NegotiateAsync(StartTlsContext context, CancellationToken ct);
}
