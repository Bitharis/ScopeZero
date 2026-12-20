using System.Net;
using System.Net.Sockets;

namespace ScopeZero.App.Features.ServiceDiscovery;

internal sealed class TcpServiceProber(
    IWireIo wire, IBannerAnalyzer banners, IStartTlsUpgrader upgrader, IEnumerable<IFallbackProbe> fallbacks) : ITcpServiceProber
{
    public async Task<ServiceResult?> ProbeAsync(IPAddress address, int port, bool active, TimeSpan timeout, CancellationToken ct)
    {
        using var connectTimeout = CancellationTokenSource.CreateLinkedTokenSource(ct);
        connectTimeout.CancelAfter(timeout);
        using var client = new TcpClient(address.AddressFamily);
        // Close with RST so probed ports do not accumulate TIME_WAIT entries.
        client.LingerState = new LingerOption(true, 0);
        try
        {
            await client.ConnectAsync(address, port, connectTimeout.Token).ConfigureAwait(false);
        }
        catch (OperationCanceledException) when (!ct.IsCancellationRequested)
        {
            return null;
        }
        catch (SocketException)
        {
            return null;
        }

        var stream = client.GetStream();
        var details = new List<string>();
        var bannerTimeout = active ? TimeSpan.FromMilliseconds(Math.Min(timeout.TotalMilliseconds, 300)) : timeout;
        var banner = await wire.ReadLineWithTimeoutAsync(stream, bannerTimeout, ct).ConfigureAwait(false);
        if (banner?.StartsWith("220-", StringComparison.Ordinal) == true)
        {
            var continuation = await wire.ReadReplyWithTimeoutAsync(stream, "220", bannerTimeout, ct).ConfigureAwait(false);
            banner += "\n" + continuation;
        }

        var service = banners.Identify(banner);
        banners.AddDetails(banner, service, details);
        if (!active)
        {
            var natsTls = service == "NATS" && banners.TryNatsInfo(banner, out var advertised) && advertised
                ? " (TLS advertised, not tested)"
                : string.Empty;
            return new ServiceResult(port, "tcp", service is null ? "open - unknown (no recognizable banner)" : $"open - {service}{natsTls}", details);
        }

        if (service is not null)
        {
            var upgrade = await upgrader.UpgradeAsync(stream, address, service, banner, details, timeout, ct).ConfigureAwait(false);
            return new ServiceResult(port, "tcp", $"open - {service}{upgrade}", details);
        }

        client.Dispose();
        var target = new ProbeTarget(address, port, timeout);
        foreach (var probe in fallbacks.Where(p => p.AppliesTo(banner)))
        {
            if (await probe.ProbeAsync(target, details, ct).ConfigureAwait(false) is { } identified)
            {
                return new ServiceResult(port, "tcp", $"open - {identified}", details);
            }
        }

        return new ServiceResult(port, "tcp", "open - unknown", details);
    }
}
