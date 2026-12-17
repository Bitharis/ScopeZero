namespace ScopeZero.App.Features.ServiceDiscovery;

/// <summary>Strategy that recognizes one UDP service by its reply to a crafted datagram.</summary>
public interface IUdpServiceProbe
{
    Task<ServiceResult?> ProbeAsync(ProbeTarget target, CancellationToken ct);
}
