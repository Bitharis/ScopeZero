namespace ScopeZero.App.Features.ServiceDiscovery;

/// <summary>Recognizes services from their greeting banner.</summary>
public interface IBannerAnalyzer
{
    /// <summary>Returns the service name for a banner line, or null when unrecognized.</summary>
    string? Identify(string? line);

    /// <summary>Parses a NATS INFO line and reports whether it advertises TLS.</summary>
    bool TryNatsInfo(string? line, out bool tlsAdvertised);

    void AddDetails(string? banner, string? service, List<string> details);
}
