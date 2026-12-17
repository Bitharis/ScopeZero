using ScopeZero.App.Features.Assessment;
using ScopeZero.App.Features.Decoders;
using ScopeZero.App.Features.Dns;
using ScopeZero.App.Features.HealthMonitor;
using ScopeZero.App.Features.Help;
using ScopeZero.App.Features.Http;
using ScopeZero.App.Features.LogViewer;
using ScopeZero.App.Features.Ping;
using ScopeZero.App.Features.Plugins;
using ScopeZero.App.Features.PortScan;
using ScopeZero.App.Features.Proxy;
using ScopeZero.App.Features.ServiceDiscovery;
using ScopeZero.App.Features.SystemMonitor;
using ScopeZero.App.Features.Themes;
using ScopeZero.App.Features.Tls;
using ScopeZero.Core.Settings;
using Microsoft.Extensions.DependencyInjection;
using Terminal.Gui.Views;

namespace ScopeZero.App.Shell;

internal static class ServiceRegistration
{
    internal static Func<IServiceProvider, FeatureView>[] AddServices(
        IServiceCollection services, Window window, FrameView host, Action<Action> dispatch)
    {
        services.AddSingleton(dispatch);
        services.AddSingleton(_ => new SettingsStore(SettingsStore.DefaultDirectory));
        services.AddSingleton(_ => new AppearanceController(window, host, SettingsStore.DefaultDirectory));
        services.AddSingleton<IPluginHost>(_ => new PluginHost(PluginHost.DefaultDirectory));
        services.AddSingleton<IPortScanner, PortScanner>();
        services.AddSingleton<IResultRenderer<PortResult>, PortResultRenderer>();
        services.AddSingleton<IResultRenderer<HttpProbeResult>, HttpProbeResultRenderer>();
        services.AddSingleton<IHttpProbeService, HttpProbeService>();
        services.AddSingleton<IResultRenderer<TlsInspection>, TlsInspectionRenderer>();
        services.AddSingleton<ITlsInspector, TlsInspector>();
        services.AddSingleton<ITlsConfigurationAnalyzer, TlsConfigurationAnalyzer>();
        services.AddSingleton<ITlsConfigurationAuditor, TlsConfigurationAuditor>();
        services.AddSingleton<IResultRenderer<TlsAuditResult>, TlsAuditResultRenderer>();
        services.AddSingleton<IResultRenderer<DnsLookupResult>, DnsLookupResultRenderer>();
        services.AddSingleton<IDnsLookup, DnsLookup>();
        services.AddServiceDiscovery();
        services.AddSingleton<INetworkProbe, NetworkProbe>();
        services.AddSingleton<IResultRenderer<IReadOnlyList<HealthEndpoint>>, HealthEndpointsRenderer>();
        services.AddSingleton<IResultRenderer<SystemSnapshot>, SystemSnapshotRenderer>();
        services.AddSingleton<IResultRenderer<PingReply>, PingReplyRenderer>();
        services.AddSingleton<IResultRenderer<TraceHop>, TraceHopRenderer>();
        services.AddSingleton<IResultRenderer<IEnumerable<string>>, LogLinesRenderer>();
        services.AddSingleton<ILogReader, LogReader>();
        services.AddSingleton<IHealthChecker, HealthChecker>();
        services.AddSingleton<IResultRenderer<AssessmentRun>, AssessmentRunRenderer>();
        services.AddSingleton<IResultRenderer<IReadOnlyList<SavedAssessment>>, SavedAssessmentsRenderer>();
        services.AddSingleton<IResultRenderer<AssessmentComparison>, AssessmentComparisonRenderer>();
        services.AddSingleton<IReportRenderer<AssessmentRun>, AssessmentJsonReport>();
        services.AddSingleton<IReportRenderer<AssessmentRun>, AssessmentHtmlReport>();
        services.AddSingleton<IReportRenderer<AssessmentRun>, AssessmentCsvReport>();
        services.AddSingleton<IReportRenderer<AssessmentRun>, AssessmentMarkdownReport>();
        services.AddSingleton<ISecurityHeaderAnalyzer, SecurityHeaderAnalyzer>();
        services.AddSingleton<IAssessmentService, AssessmentService>();
        services.AddSingleton<IResultRenderer<IReadOnlyList<CapturedFlow>>, FlowListRenderer>();
        services.AddSingleton<IResultRenderer<CapturedFlow>>(sp => new FlowDetailRenderer(sp.GetRequiredService<IPluginHost>().TryDecode));
        services.AddSingleton<IProxyServerFactory, ProxyServerFactory>();
        services.AddPassiveFlowScanning();
        services.AddScoped<IProcessSampler, ProcessSampler>();
        services.AddScoped<IAssessmentStore, AssessmentStore>();

        return
        [
            AddFeature<HttpView>(services),
            AddFeature<DnsView>(services),
            AddFeature<TlsView>(services),
            AddFeature<PortScanView>(services),
            AddFeature<ServiceDiscoveryView>(services),
            AddFeature<PingView>(services),
            AddFeature<LogViewerView>(services),
            AddFeature<SystemMonitorView>(services),
            AddFeature<HealthMonitorView>(services),
            AddFeature<DecodersView>(services),
            AddFeature<ProxyView>(services),
            AddFeature<PluginsView>(services),
            AddFeature<AssessmentView>(services),
            AddFeature<HelpView>(services),
            AddFeature<ThemesView>(services),
        ];
    }

    private static Func<IServiceProvider, FeatureView> AddFeature<T>(IServiceCollection services) where T : FeatureView
    {
        services.AddScoped<T>();
        return static provider => provider.GetRequiredService<T>();
    }
}
