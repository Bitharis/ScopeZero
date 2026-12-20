using System.Net;

namespace ScopeZero.App.Features.ServiceDiscovery;

/// <summary>Scans ports for recognizable network services.</summary>
public interface IServiceDiscovery
{
    /// <summary>
    /// Probes the ports and reports open TCP ports and identified UDP services.
    /// <paramref name="options"/> defaults to <see cref="DiscoveryOptions.Default"/>.
    /// </summary>
    Task<ServiceSummary> ScanAsync(
        IPAddress address, IReadOnlyList<int> ports, string transport, bool active, TimeSpan timeout,
        IProgress<ServiceResult>? progress = null, CancellationToken ct = default, DiscoveryOptions? options = null);
}
