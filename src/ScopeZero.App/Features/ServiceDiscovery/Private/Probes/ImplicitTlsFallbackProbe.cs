using System.Net.Security;
using System.Net.Sockets;
using System.Security.Authentication;

namespace ScopeZero.App.Features.ServiceDiscovery;

/// <summary>Detects services behind an implicit TLS listener (SMTP, HTTPS, Redis or unknown).</summary>
internal sealed class ImplicitTlsFallbackProbe(
    IWireIo wire, IBannerAnalyzer banners, ITlsReporter tls, ISmtpSession smtp, IHttpWire http) : IFallbackProbe
{
    public bool AppliesTo(string? banner) => true;

    public async Task<string?> ProbeAsync(ProbeTarget target, List<string> details, CancellationToken ct)
    {
        var (address, port, timeout) = target;
        using var handshakeLimit = CancellationTokenSource.CreateLinkedTokenSource(ct);
        handshakeLimit.CancelAfter(timeout);
        using var client = new TcpClient(address.AddressFamily);
        try
        {
            await client.ConnectAsync(address, port, handshakeLimit.Token).ConfigureAwait(false);
            SslPolicyErrors errors = SslPolicyErrors.None;
            using var ssl = new SslStream(client.GetStream(), false, (_, _, _, e) => { errors = e; return true; });
            await ssl.AuthenticateAsClientAsync(new SslClientAuthenticationOptions { TargetHost = address.ToString() }, handshakeLimit.Token).ConfigureAwait(false);
            var security = tls.Describe("implicit TLS", errors);
            var tlsDetails = new List<string>();
            tls.AddDetails(ssl, tlsDetails);
            try
            {
                var bannerTimeout = TimeSpan.FromMilliseconds(Math.Min(timeout.TotalMilliseconds, 300));
                var banner = await wire.ReadLineWithTimeoutAsync(ssl, bannerTimeout, ct).ConfigureAwait(false);
                if (banner?.StartsWith("220-", StringComparison.Ordinal) == true)
                {
                    var continuation = await wire.ReadReplyWithTimeoutAsync(ssl, "220", bannerTimeout, ct).ConfigureAwait(false);
                    banner += "\n" + continuation;
                }

                using var limit = CancellationTokenSource.CreateLinkedTokenSource(ct);
                limit.CancelAfter(timeout);
                var service = banners.Identify(banner);
                if (service is not null)
                {
                    details.AddRange(tlsDetails);
                    banners.AddDetails(banner, service, details);
                    if (service == "SMTP")
                    {
                        try
                        {
                            await smtp.ReadCapabilitiesAsync(ssl, details, limit.Token).ConfigureAwait(false);
                        }
                        catch (OperationCanceledException) when (!ct.IsCancellationRequested)
                        {
                            details.Add("SMTP EHLO: incomplete (timeout)");
                        }
                        catch (IOException)
                        {
                            details.Add("SMTP EHLO: incomplete (connection error)");
                        }
                    }

                    return $"{service} ({security})";
                }

                await wire.WriteAsync(ssl, http.BuildRequest(address), limit.Token).ConfigureAwait(false);
                if (await http.ReadResponseAsync(ssl, details, limit.Token, ct).ConfigureAwait(false))
                {
                    details.AddRange(tlsDetails);
                    return $"HTTPS ({security})";
                }
            }
            catch (OperationCanceledException) when (!ct.IsCancellationRequested) { }
            catch (IOException) { }

            var redisErrors = await ProbeRedisAsync(target, details, ct).ConfigureAwait(false);
            if (redisErrors is { } redisCertificateErrors)
            {
                return $"Redis ({tls.Describe("implicit TLS", redisCertificateErrors)})";
            }

            details.AddRange(tlsDetails);
            return $"unknown service ({security})";
        }
        catch (OperationCanceledException) when (!ct.IsCancellationRequested) { return null; }
        catch (Exception ex) when (ex is IOException or SocketException or AuthenticationException) { return null; }
    }

    private async Task<SslPolicyErrors?> ProbeRedisAsync(ProbeTarget target, List<string> details, CancellationToken ct)
    {
        using var limit = CancellationTokenSource.CreateLinkedTokenSource(ct);
        limit.CancelAfter(target.Timeout);
        using var client = new TcpClient(target.Address.AddressFamily);
        try
        {
            await client.ConnectAsync(target.Address, target.Port, limit.Token).ConfigureAwait(false);
            SslPolicyErrors errors = SslPolicyErrors.None;
            using var ssl = new SslStream(client.GetStream(), false, (_, _, _, e) => { errors = e; return true; });
            await ssl.AuthenticateAsClientAsync(new SslClientAuthenticationOptions { TargetHost = target.Address.ToString() }, limit.Token).ConfigureAwait(false);
            await wire.WriteAsync(ssl, RedisWire.Ping, limit.Token).ConfigureAwait(false);
            if (!RedisWire.IsResponse(await wire.ReadLineAsync(ssl, limit.Token).ConfigureAwait(false))) return null;
            tls.AddDetails(ssl, details);
            return errors;
        }
        catch (OperationCanceledException) when (!ct.IsCancellationRequested) { return null; }
        catch (Exception ex) when (ex is IOException or SocketException or AuthenticationException) { return null; }
    }
}
