using System.Net;
using ScopeZero.App.Features.Plugins;

namespace ScopeZero.App.Features.Proxy;

/// <summary>Configures an intercepting proxy server.</summary>
public sealed record ProxyOptions(
    int Port = 8888,
    bool IgnoreUpstreamCertErrors = false,
    CaptureRules? Rules = null,
    RewriteRuleSet? Rewrites = null,
    IPluginHost? Plugins = null,
    IPAddress? BindAddress = null,
    Uri? ForwardTo = null);
