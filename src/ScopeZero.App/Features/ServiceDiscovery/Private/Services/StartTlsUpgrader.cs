using System.Net;
using System.Net.Security;
using System.Net.Sockets;
using System.Security.Authentication;

namespace ScopeZero.App.Features.ServiceDiscovery;

internal sealed class StartTlsUpgrader(IEnumerable<IStartTlsProtocol> protocols, ITlsReporter tls) : IStartTlsUpgrader
{
    public async Task<string> UpgradeAsync(
        Stream stream, IPAddress address, string service, string? banner, List<string> details,
        TimeSpan timeout, CancellationToken ct)
    {
        var protocol = protocols.FirstOrDefault(p => p.Service == service);
        if (protocol is null) return string.Empty;

        using var limit = CancellationTokenSource.CreateLinkedTokenSource(ct);
        limit.CancelAfter(timeout);
        try
        {
            var mode = await protocol.NegotiateAsync(new StartTlsContext(stream, address, banner, details), limit.Token).ConfigureAwait(false);
            if (mode is null) return string.Empty;

            SslPolicyErrors errors = SslPolicyErrors.None;
            using var ssl = new SslStream(stream, true, (_, _, _, e) => { errors = e; return true; });
            await ssl.AuthenticateAsClientAsync(new SslClientAuthenticationOptions { TargetHost = address.ToString() }, limit.Token).ConfigureAwait(false);
            tls.AddDetails(ssl, details);
            return $" ({tls.Describe(mode, errors)})";
        }
        catch (OperationCanceledException) when (!ct.IsCancellationRequested) { return " (TLS probe timed out)"; }
        catch (Exception ex) when (ex is IOException or SocketException or AuthenticationException)
        {
            return $" (TLS probe failed: {ex.Message})";
        }
    }
}
