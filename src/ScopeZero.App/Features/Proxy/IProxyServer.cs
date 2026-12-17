namespace ScopeZero.App.Features.Proxy;

/// <summary>Runs a proxy instance for a single capture session.</summary>
public interface IProxyServer : IDisposable
{
    int Start();

    Task RunAsync(CancellationToken ct);

    void SetRewrites(RewriteRuleSet rewrites);
}
