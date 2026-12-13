using System.Net.Security;

namespace ScopeZero.App.Features.ServiceDiscovery;

/// <summary>Formats negotiated TLS information for probe output.</summary>
public interface ITlsReporter
{
    void AddDetails(SslStream ssl, List<string> details);

    string Describe(string mode, SslPolicyErrors errors);
}
