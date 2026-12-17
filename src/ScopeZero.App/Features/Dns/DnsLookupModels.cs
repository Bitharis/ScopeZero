namespace ScopeZero.App.Features.Dns;

/// <summary>Represents a DNS resource record formatted for display.</summary>
public sealed record DnsRecordRow(string Name, string Type, int Ttl, string Data);

/// <summary>Represents the records and server information returned by a DNS query.</summary>
public sealed record DnsLookupResult(IReadOnlyList<DnsRecordRow> Records, string? Error, string Server);
