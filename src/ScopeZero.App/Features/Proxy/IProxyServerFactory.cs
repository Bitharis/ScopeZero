namespace ScopeZero.App.Features.Proxy;

/// <summary>Creates proxy instances with session-specific options.</summary>
public interface IProxyServerFactory
{
    IProxyServer Create(CertificateAuthority ca, FlowStore store, ProxyOptions options);
}
