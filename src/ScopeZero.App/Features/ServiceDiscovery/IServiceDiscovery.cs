using System.Net;

namespace ScopeZero.App.Features.ServiceDiscovery;

/// <summary>Scans ports for recognizable network services.</summary>
public interface IServiceDiscovery
{
    Task<ServiceSummary> ScanAsync(
        IPAddress address, IReadOnlyList<int> ports, string transport, bool active, TimeSpan timeout,
        IProgress<ServiceResult>? progress = null, CancellationToken ct = default);
}
