using System.Security.Cryptography;

namespace ScopeZero.App.Features.ServiceDiscovery;

internal sealed class NtpUdpProbe(IUdpExchange exchange) : IUdpServiceProbe
{
    public async Task<ServiceResult?> ProbeAsync(ProbeTarget target, CancellationToken ct)
    {
        var ntp = new byte[48];
        ntp[0] = 0x23;
        RandomNumberGenerator.Fill(ntp.AsSpan(40, 8));
        var response = await exchange.ExchangeAsync(target, ntp, ct).ConfigureAwait(false);
        if (response is { Length: >= 48 } && (response[0] & 7) == 4 && ((response[0] >> 3) & 7) is 3 or 4
            && response.AsSpan(24, 8).SequenceEqual(ntp.AsSpan(40, 8)))
        {
            return new ServiceResult(target.Port, "udp", "NTP",
                [$"NTP version: {(response[0] >> 3) & 7}",
                    $"NTP stratum: {response[1]}{(response[1] == 0 ? " (unspecified or invalid)" : string.Empty)}"]);
        }

        return null;
    }
}
