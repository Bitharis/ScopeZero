namespace ScopeZero.App.Features.ServiceDiscovery;

/// <summary>SMTP dialogue steps reused by several probes.</summary>
public interface ISmtpSession
{
    /// <summary>Sends EHLO, records the capability lines and returns the raw reply.</summary>
    Task<string> ReadCapabilitiesAsync(Stream stream, List<string> details, CancellationToken ct);
}
