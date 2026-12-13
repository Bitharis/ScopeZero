namespace ScopeZero.App.Features.ServiceDiscovery;

/// <summary>NATS announces TLS support in its INFO banner and upgrades without a command.</summary>
internal sealed class NatsStartTls(IBannerAnalyzer banners) : IStartTlsProtocol
{
    public string Service => "NATS";

    public Task<string?> NegotiateAsync(StartTlsContext context, CancellationToken ct) =>
        Task.FromResult<string?>(banners.TryNatsInfo(context.Banner, out var advertised) && advertised ? "TLS after INFO" : null);
}
