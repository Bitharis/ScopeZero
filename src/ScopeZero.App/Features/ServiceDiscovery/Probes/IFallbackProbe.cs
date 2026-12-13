namespace ScopeZero.App.Features.ServiceDiscovery;

/// <summary>Strategy that identifies a TCP service from scratch when its banner was not recognized. Tried in registration order.</summary>
public interface IFallbackProbe
{
    /// <summary>Whether this probe is worth trying given the banner that was read.</summary>
    bool AppliesTo(string? banner);

    /// <summary>Returns the service description, or null when the endpoint is not this service.</summary>
    Task<string?> ProbeAsync(ProbeTarget target, List<string> details, CancellationToken ct);
}
