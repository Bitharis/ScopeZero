using System.Net;

namespace ScopeZero.App.Features.ServiceDiscovery;

/// <summary>Runs the matching <see cref="IStartTlsProtocol"/> and the TLS handshake that follows it.</summary>
public interface IStartTlsUpgrader
{
    /// <summary>Returns a description suffix such as " (STARTTLS, certificate valid)", or empty when no upgrade happened.</summary>
    Task<string> UpgradeAsync(
        Stream stream, IPAddress address, string service, string? banner, List<string> details,
        TimeSpan timeout, CancellationToken ct);
}
