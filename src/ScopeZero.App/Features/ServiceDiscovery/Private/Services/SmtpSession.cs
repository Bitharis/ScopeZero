namespace ScopeZero.App.Features.ServiceDiscovery;

internal sealed class SmtpSession(IWireIo wire) : ISmtpSession
{
    public async Task<string> ReadCapabilitiesAsync(Stream stream, List<string> details, CancellationToken ct)
    {
        await wire.WriteAsync(stream, "EHLO scopezero.invalid\r\n", ct).ConfigureAwait(false);
        var capabilities = await wire.ReadReplyAsync(stream, "250", ct).ConfigureAwait(false);
        foreach (var line in capabilities.Split('\n', StringSplitOptions.RemoveEmptyEntries))
        {
            if (line.StartsWith("250", StringComparison.Ordinal)) ProbeDetails.Add(details, "SMTP EHLO", line.TrimEnd('\r'));
        }

        return capabilities;
    }
}
