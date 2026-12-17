using ScopeZero.App.Shell;
using Microsoft.Extensions.DependencyInjection;

namespace ScopeZero.App.Features.Proxy;

internal static class PassiveScanRegistration
{
    /// <summary>
    /// Registers the passive flow scanner and its checks. Additional <see cref="IFlowCheck"/> implementations
    /// can be registered to extend it.
    /// </summary>
    internal static IServiceCollection AddPassiveFlowScanning(this IServiceCollection services)
    {
        services.AddSingleton<IFlowScanner, PassiveFlowScanner>();
        services.AddSingleton<IResultRenderer<IReadOnlyList<FlowIssue>>, FlowIssuesRenderer>();

        services.AddSingleton<IFlowCheck, SecretExposureCheck>();
        services.AddSingleton<IFlowCheck, TokenInUrlCheck>();
        services.AddSingleton<IFlowCheck, ErrorDisclosureCheck>();
        services.AddSingleton<IFlowCheck, SensitiveCachingCheck>();
        services.AddSingleton<IFlowCheck, MixedContentCheck>();
        return services;
    }
}
