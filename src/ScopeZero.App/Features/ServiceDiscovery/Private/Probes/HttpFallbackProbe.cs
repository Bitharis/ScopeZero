using System.Net.Sockets;

namespace ScopeZero.App.Features.ServiceDiscovery;

internal sealed class HttpFallbackProbe(IWireIo wire, IHttpWire http) : IFallbackProbe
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
            await wire.WriteAsync(stream, http.BuildRequest(target.Address), limit.Token).ConfigureAwait(false);
            return await http.ReadResponseAsync(stream, details, limit.Token, ct).ConfigureAwait(false) ? "HTTP" : null;
        }
        catch (OperationCanceledException) when (!ct.IsCancellationRequested) { return null; }
        catch (Exception ex) when (ex is SocketException or IOException) { return null; }
    }
}
