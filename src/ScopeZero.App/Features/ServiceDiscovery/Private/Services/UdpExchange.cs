using System.Net.Sockets;

namespace ScopeZero.App.Features.ServiceDiscovery;

internal sealed class UdpExchange : IUdpExchange
{
    public async Task<byte[]?> ExchangeAsync(ProbeTarget target, byte[] request, CancellationToken ct)
    {
        using var limit = CancellationTokenSource.CreateLinkedTokenSource(ct);
        limit.CancelAfter(target.Timeout);
        using var client = new UdpClient(target.Address.AddressFamily);
        try
        {
            client.Connect(target.Address, target.Port);
            await client.SendAsync(request, limit.Token).ConfigureAwait(false);
            var result = await client.ReceiveAsync(limit.Token).ConfigureAwait(false);
            return result.Buffer;
        }
        catch (OperationCanceledException) when (!ct.IsCancellationRequested) { return null; }
        catch (SocketException) { return null; }
    }
}
