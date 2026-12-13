namespace ScopeZero.App.Features.PortScan;

/// <summary>Parses port specifications and performs bounded concurrent TCP connect scans.</summary>
public interface IPortScanner
{
    /// <summary>Parses comma- or space-separated ports and port ranges.</summary>
    IReadOnlyList<int> ParsePorts(string spec);

    /// <summary>Scans ports concurrently and returns results ordered by port.</summary>
    Task<IReadOnlyList<PortResult>> ScanAsync(
        string host, IReadOnlyList<int> ports, TimeSpan timeout, int concurrency,
        IProgress<PortResult>? progress = null, CancellationToken ct = default);

    /// <summary>Attempts a TCP connection to one port.</summary>
    Task<PortResult> ProbeAsync(string host, int port, TimeSpan timeout, CancellationToken ct);
}
