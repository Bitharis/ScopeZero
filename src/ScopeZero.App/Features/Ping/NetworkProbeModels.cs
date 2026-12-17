using System.Net;
using System.Net.NetworkInformation;

namespace ScopeZero.App.Features.Ping;

/// <summary>Represents one ICMP echo response.</summary>
public sealed record PingReply(int Sequence, IPStatus Status, IPAddress? Address, long RoundTripMs);

/// <summary>Represents one hop discovered during a traceroute.</summary>
public sealed record TraceHop(int Ttl, IPAddress? Address, long RoundTripMs, IPStatus Status);
