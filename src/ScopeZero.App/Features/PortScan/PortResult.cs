namespace ScopeZero.App.Features.PortScan;

/// <summary>Represents the result of a TCP port probe.</summary>
public sealed record PortResult(int Port, bool Open, TimeSpan Elapsed);
