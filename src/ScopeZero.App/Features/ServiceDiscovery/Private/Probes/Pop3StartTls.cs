namespace ScopeZero.App.Features.ServiceDiscovery;

internal sealed class Pop3StartTls(IWireIo wire) : IStartTlsProtocol
{
    public string Service => "POP3";

    public async Task<string?> NegotiateAsync(StartTlsContext context, CancellationToken ct)
    {
        await wire.WriteAsync(context.Stream, "STLS\r\n", ct).ConfigureAwait(false);
        var reply = await wire.ReadLineAsync(context.Stream, ct).ConfigureAwait(false);
        return reply?.StartsWith("+OK", StringComparison.OrdinalIgnoreCase) == true ? "STARTTLS" : null;
    }
}
