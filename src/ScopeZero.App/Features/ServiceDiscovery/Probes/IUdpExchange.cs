namespace ScopeZero.App.Features.ServiceDiscovery;

/// <summary>Sends one datagram and waits for a single reply.</summary>
public interface IUdpExchange
{
    /// <summary>Returns null on timeout or socket failure.</summary>
    Task<byte[]?> ExchangeAsync(ProbeTarget target, byte[] request, CancellationToken ct);
}
