using System.Net;

namespace ScopeZero.App.Features.ServiceDiscovery;

/// <summary>Minimal HTTP request/response handling for service identification.</summary>
public interface IHttpWire
{
    string BuildRequest(IPAddress address);

    /// <summary>Reads a status line and selected headers; false when the peer is not speaking HTTP.</summary>
    Task<bool> ReadResponseAsync(Stream stream, List<string> details, CancellationToken limit, CancellationToken ct);
}
