using System.Net;

namespace ScopeZero.App.Features.ServiceDiscovery;

/// <summary>Connects to one TCP port and identifies the service behind it.</summary>
public interface ITcpServiceProber
{
    /// <summary>Returns null when the port is closed.</summary>
    Task<ServiceResult?> ProbeAsync(IPAddress address, int port, bool active, TimeSpan timeout, CancellationToken ct);
}
