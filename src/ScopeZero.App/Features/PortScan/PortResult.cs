namespace ScopeZero.App.Features.PortScan;

/// <summary>Represents the result of a TCP port probe.</summary>
/// <param name="Port">The probed port.</param>
/// <param name="State">Whether the port is open, closed or filtered.</param>
/// <param name="Elapsed">Duration of the final attempt.</param>
/// <param name="Attempts">Number of probes sent to the port.</param>
public sealed record PortResult(int Port, PortState State, TimeSpan Elapsed, int Attempts = 1)
{
    /// <summary>Gets whether the port accepted a connection.</summary>
    public bool Open => State == PortState.Open;
}
