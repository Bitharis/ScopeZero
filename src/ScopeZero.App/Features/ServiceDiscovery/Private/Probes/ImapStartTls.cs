namespace ScopeZero.App.Features.ServiceDiscovery;

internal sealed class ImapStartTls(IWireIo wire) : IStartTlsProtocol
{
    public string Service => "IMAP";

    public async Task<string?> NegotiateAsync(StartTlsContext context, CancellationToken ct)
    {
        await wire.WriteAsync(context.Stream, "a001 STARTTLS\r\n", ct).ConfigureAwait(false);
        var reply = await wire.ReadTaggedReplyAsync(context.Stream, "a001 ", ct).ConfigureAwait(false);
        return reply?.StartsWith("a001 OK", StringComparison.OrdinalIgnoreCase) == true ? "STARTTLS" : null;
    }
}
