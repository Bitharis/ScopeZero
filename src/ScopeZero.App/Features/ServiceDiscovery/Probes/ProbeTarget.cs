using System.Net;

namespace ScopeZero.App.Features.ServiceDiscovery;

/// <summary>The endpoint a probe talks to and the time budget it may spend.</summary>
public sealed record ProbeTarget(IPAddress Address, int Port, TimeSpan Timeout);

/// <summary>Everything a STARTTLS strategy needs to negotiate on an already-open connection.</summary>
public sealed record StartTlsContext(Stream Stream, IPAddress Address, string? Banner, List<string> Details);
