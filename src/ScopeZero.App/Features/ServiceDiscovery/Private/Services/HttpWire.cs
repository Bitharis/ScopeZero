using System.Net;
using System.Net.Sockets;

namespace ScopeZero.App.Features.ServiceDiscovery;

internal sealed class HttpWire(IWireIo wire) : IHttpWire
{
    public string BuildRequest(IPAddress address) =>
        $"HEAD / HTTP/1.0\r\nHost: {(address.AddressFamily == AddressFamily.InterNetworkV6 ? $"[{address}]" : address.ToString())}\r\n\r\n";

    public async Task<bool> ReadResponseAsync(Stream stream, List<string> details, CancellationToken limit, CancellationToken ct)
    {
        var status = await wire.ReadLineAsync(stream, limit).ConfigureAwait(false);
        if (status?.StartsWith("HTTP/", StringComparison.OrdinalIgnoreCase) != true) return false;
        ProbeDetails.Add(details, "HTTP status", status);
        try
        {
            for (var i = 0; i < 64; i++)
            {
                var line = await wire.ReadLineAsync(stream, limit).ConfigureAwait(false);
                if (line is null)
                {
                    details.Add("HTTP headers: incomplete (connection closed)");
                    return true;
                }

                if (line.Length == 0) return true;
                var colon = line.IndexOf(':', StringComparison.Ordinal);
                if (colon <= 0) continue;
                var name = line[..colon];
                if (name.Equals("Server", StringComparison.OrdinalIgnoreCase)
                    || name.Equals("Content-Type", StringComparison.OrdinalIgnoreCase)
                    || name.Equals("Date", StringComparison.OrdinalIgnoreCase)
                    || name.Equals("X-Powered-By", StringComparison.OrdinalIgnoreCase)
                    || name.Equals("Via", StringComparison.OrdinalIgnoreCase))
                {
                    ProbeDetails.Add(details, "HTTP " + name, line[(colon + 1)..].Trim());
                }
            }

            details.Add("HTTP headers: truncated after 64 lines");
        }
        catch (OperationCanceledException) when (!ct.IsCancellationRequested)
        {
            details.Add("HTTP headers: incomplete (timeout)");
        }
        catch (IOException)
        {
            details.Add("HTTP headers: incomplete (connection error)");
        }

        return true;
    }
}
