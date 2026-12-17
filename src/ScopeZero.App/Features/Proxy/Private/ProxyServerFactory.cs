namespace ScopeZero.App.Features.Proxy;

internal sealed class ProxyServerFactory : IProxyServerFactory
{
    public IProxyServer Create(CertificateAuthority ca, FlowStore store, ProxyOptions options) =>
        new ProxyServer(ca, store, options);
}
