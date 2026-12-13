namespace ScopeZero.App.Features.ServiceDiscovery;

internal sealed class FtpStartTls(IWireIo wire) : IStartTlsProtocol
{
    public string Service => "FTP";

    public async Task<string?> NegotiateAsync(StartTlsContext context, CancellationToken ct)
    {
        await wire.WriteAsync(context.Stream, "AUTH TLS\r\n", ct).ConfigureAwait(false);
        var reply = await wire.ReadReplyAsync(context.Stream, "234", ct).ConfigureAwait(false);
        return reply.StartsWith("234", StringComparison.OrdinalIgnoreCase) ? "STARTTLS" : null;
    }
}
