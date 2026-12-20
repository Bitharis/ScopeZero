namespace ScopeZero.App.Features.PortScan;

/// <summary>Parses port specifications and performs adaptive TCP connect scans.</summary>
public interface IPortScanner
{
    /// <summary>Parses comma- or space-separated ports and port ranges.</summary>
    IReadOnlyList<int> ParsePorts(string spec);

    /// <summary>
    /// Scans ports with adaptive timeouts, parallelism and retries, reporting each port once its state is final.
    /// Returns results ordered by port.
    /// </summary>
    Task<IReadOnlyList<PortResult>> ScanAsync(
        string host, IReadOnlyList<int> ports, PortScanOptions options,
        IProgress<PortResult>? progress = null, CancellationToken ct = default);

    /// <summary>Probes one port, retrying once within <paramref name="timeout"/> if there is no answer.</summary>
    Task<PortResult> ProbeAsync(string host, int port, TimeSpan timeout, CancellationToken ct);
}
