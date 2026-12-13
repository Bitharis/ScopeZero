namespace ScopeZero.App.Features.ServiceDiscovery;

/// <summary>Tries each <see cref="IUdpServiceProbe"/> against one UDP port.</summary>
public interface IUdpServiceProber
{
    Task<ServiceResult?> ProbeAsync(ProbeTarget target, CancellationToken ct);
}
