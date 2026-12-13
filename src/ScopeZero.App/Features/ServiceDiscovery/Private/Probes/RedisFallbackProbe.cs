using System.Net.Sockets;

namespace ScopeZero.App.Features.ServiceDiscovery;

internal sealed class RedisFallbackProbe(IWireIo wire) : IFallbackProbe
{
    public bool AppliesTo(string? banner) => true;

    public async Task<string?> ProbeAsync(ProbeTarget target, List<string> details, CancellationToken ct)
    {
        using var limit = CancellationTokenSource.CreateLinkedTokenSource(ct);
        limit.CancelAfter(target.Timeout);
        using var client = new TcpClient(target.Address.AddressFamily);
        try
        {
            await client.ConnectAsync(target.Address, target.Port, limit.Token).ConfigureAwait(false);
            var stream = client.GetStream();
            await wire.WriteAsync(stream, RedisWire.Ping, limit.Token).ConfigureAwait(false);
            var reply = await wire.ReadLineAsync(stream, limit.Token).ConfigureAwait(false);
            return RedisWire.IsResponse(reply) ? "Redis" : null;
        }
        catch (OperationCanceledException) when (!ct.IsCancellationRequested) { return null; }
        catch (Exception ex) when (ex is SocketException or IOException) { return null; }
    }
}
