using System.Net.Sockets;

namespace ScopeZero.App.Features.ServiceDiscovery;

/// <summary>Detects SMTP/FTP servers whose banner was not recognized but which greet with a 220 reply.</summary>
internal sealed class GreetingFallbackProbe(IWireIo wire, IStartTlsUpgrader upgrader) : IFallbackProbe
{
    public bool AppliesTo(string? banner) => banner?.StartsWith("220", StringComparison.Ordinal) == true;

    public async Task<string?> ProbeAsync(ProbeTarget target, List<string> details, CancellationToken ct)
    {
        foreach (var protocol in new[] { "SMTP", "FTP" })
        {
            using var limit = CancellationTokenSource.CreateLinkedTokenSource(ct);
            limit.CancelAfter(target.Timeout);
            using var client = new TcpClient(target.Address.AddressFamily);
            try
            {
                await client.ConnectAsync(target.Address, target.Port, limit.Token).ConfigureAwait(false);
                var stream = client.GetStream();
                var greeting = await wire.ReadReplyAsync(stream, "220", limit.Token).ConfigureAwait(false);
                if (!greeting.StartsWith("220", StringComparison.Ordinal)) continue;
                var expected = protocol == "SMTP" ? "250" : "215";
                await wire.WriteAsync(stream, protocol == "SMTP" ? "EHLO scopezero.invalid\r\n" : "SYST\r\n", limit.Token).ConfigureAwait(false);
                var reply = await wire.ReadReplyAsync(stream, expected, limit.Token).ConfigureAwait(false);
                if (!reply.StartsWith(expected, StringComparison.Ordinal)) continue;
                var upgrade = await upgrader.UpgradeAsync(stream, target.Address, protocol, null, details, target.Timeout, ct).ConfigureAwait(false);
                return protocol + upgrade;
            }
            catch (OperationCanceledException) when (!ct.IsCancellationRequested) { }
            catch (Exception ex) when (ex is SocketException or IOException) { }
        }

        return null;
    }
}
