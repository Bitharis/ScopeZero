using System.Security.Cryptography;

namespace ScopeZero.App.Features.ServiceDiscovery;

internal sealed class DnsUdpProbe(IUdpExchange exchange) : IUdpServiceProbe
{
    private const int HeaderLength = 12;
    private const byte ResponseFlag = 0x80; // QR bit in the first flags byte: set on responses.

    // Header flags: standard query (opcode 0), recursion not desired.
    private const byte FlagsHigh = 0x00;
    private const byte FlagsLow = 0x00;

    private const byte QuestionCount = 1;
    private const byte RootName = 0; // A single zero-length label is the root name ".".
    private const byte TypeNs = 2;
    private const byte ClassIn = 1;

    public async Task<ServiceResult?> ProbeAsync(ProbeTarget target, CancellationToken ct)
    {
        var query = BuildQuery();
        var response = await exchange.ExchangeAsync(target, query, ct).ConfigureAwait(false);
        return IsResponseTo(query, response)
            ? new ServiceResult(target.Port, "udp", "DNS")
            : null;
    }

    /// <summary>Builds the smallest valid query: the NS records of the root zone, with a random transaction ID.</summary>
    private static byte[] BuildQuery()
    {
        byte[] query =
        [
            0, 0,                   // transaction ID, randomized below
            FlagsHigh, FlagsLow,    // flags
            0, QuestionCount,       // QDCOUNT
            0, 0,                   // ANCOUNT
            0, 0,                   // NSCOUNT
            0, 0,                   // ARCOUNT
            RootName,               // QNAME
            0, TypeNs,              // QTYPE
            0, ClassIn,             // QCLASS
        ];
        RandomNumberGenerator.Fill(query.AsSpan(0, 2));
        return query;
    }

    /// <summary>A reply counts as DNS when it echoes the transaction ID and has the response flag set.</summary>
    private static bool IsResponseTo(byte[] query, byte[]? response) =>
        response is { Length: >= HeaderLength }
        && response[0] == query[0]
        && response[1] == query[1]
        && (response[2] & ResponseFlag) != 0;
}
