using ScopeZero.App.Shell;
using Microsoft.Extensions.DependencyInjection;

namespace ScopeZero.App.Features.ServiceDiscovery;

internal static class ServiceDiscoveryRegistration
{
    /// <summary>
    /// Registers service discovery and its probe strategies. Fallback probes run in registration order,
    /// so additional <see cref="IFallbackProbe"/>, <see cref="IUdpServiceProbe"/> or <see cref="IStartTlsProtocol"/>
    /// implementations can be added to extend detection.
    /// </summary>
    internal static IServiceCollection AddServiceDiscovery(this IServiceCollection services)
    {
        services.AddSingleton<IServiceDiscovery, ServiceDiscovery>();
        services.AddSingleton<IResultRenderer<ServiceResult>, ServiceResultRenderer>();
        services.AddSingleton<ITcpServiceProber, TcpServiceProber>();
        services.AddSingleton<IUdpServiceProber, UdpServiceProber>();

        services.AddSingleton<IWireIo, WireIo>();
        services.AddSingleton<IBannerAnalyzer, BannerAnalyzer>();
        services.AddSingleton<ITlsReporter, TlsReporter>();
        services.AddSingleton<ISmtpSession, SmtpSession>();
        services.AddSingleton<IHttpWire, HttpWire>();
        services.AddSingleton<IUdpExchange, UdpExchange>();
        services.AddSingleton<IStartTlsUpgrader, StartTlsUpgrader>();

        services.AddSingleton<IStartTlsProtocol, SmtpStartTls>();
        services.AddSingleton<IStartTlsProtocol, FtpStartTls>();
        services.AddSingleton<IStartTlsProtocol, ImapStartTls>();
        services.AddSingleton<IStartTlsProtocol, Pop3StartTls>();
        services.AddSingleton<IStartTlsProtocol, NatsStartTls>();

        services.AddSingleton<IFallbackProbe, GreetingFallbackProbe>();
        services.AddSingleton<IFallbackProbe, ImplicitTlsFallbackProbe>();
        services.AddSingleton<IFallbackProbe, HttpFallbackProbe>();
        services.AddSingleton<IFallbackProbe, RedisFallbackProbe>();

        services.AddSingleton<IUdpServiceProbe, DnsUdpProbe>();
        services.AddSingleton<IUdpServiceProbe, NtpUdpProbe>();
        return services;
    }
}
