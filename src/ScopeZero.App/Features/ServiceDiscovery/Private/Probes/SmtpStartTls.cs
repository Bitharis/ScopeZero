namespace ScopeZero.App.Features.ServiceDiscovery;

internal sealed class SmtpStartTls(IWireIo wire, ISmtpSession smtp) : IStartTlsProtocol
{
    public string Service => "SMTP";

    public async Task<string?> NegotiateAsync(StartTlsContext context, CancellationToken ct)
    {
        var capabilities = await smtp.ReadCapabilitiesAsync(context.Stream, context.Details, ct).ConfigureAwait(false);
        if (!capabilities.Contains("STARTTLS", StringComparison.OrdinalIgnoreCase)) return null;
        await wire.WriteAsync(context.Stream, "STARTTLS\r\n", ct).ConfigureAwait(false);
        var reply = await wire.ReadReplyAsync(context.Stream, "220", ct).ConfigureAwait(false);
        return reply.StartsWith("220", StringComparison.OrdinalIgnoreCase) ? "STARTTLS" : null;
    }
}
