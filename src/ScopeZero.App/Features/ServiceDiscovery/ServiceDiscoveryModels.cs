namespace ScopeZero.App.Features.ServiceDiscovery;

/// <summary>A service identified on a port, or an open TCP port whose service is unknown.</summary>
public sealed record ServiceResult(int Port, string Transport, string Description, IReadOnlyList<string>? Details = null);

/// <summary>Counts the conclusive results of a discovery run.</summary>
public sealed record ServiceSummary(int TcpOpen, int UdpIdentified);
