using DnsClient;

namespace ScopeZero.App.Features.Dns;

/// <summary>Queries DNS records and formats answers for display.</summary>
public interface IDnsLookup
{
    /// <summary>Gets the record types supported by the lookup interface.</summary>
    IReadOnlyList<QueryType> SupportedTypes { get; }

    /// <summary>Queries a DNS name or reverse-lookup address using the selected server.</summary>
    Task<DnsLookupResult> QueryAsync(
        string name, QueryType type, string? server = null, CancellationToken ct = default);
}
