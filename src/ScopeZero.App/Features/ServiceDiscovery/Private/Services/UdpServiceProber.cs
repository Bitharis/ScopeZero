namespace ScopeZero.App.Features.ServiceDiscovery;

internal sealed class UdpServiceProber(IEnumerable<IUdpServiceProbe> probes) : IUdpServiceProber
{
    public async Task<ServiceResult?> ProbeAsync(ProbeTarget target, CancellationToken ct)
    {
        foreach (var probe in probes)
        {
            if (await probe.ProbeAsync(target, ct).ConfigureAwait(false) is { } result) return result;
        }

        return null;
    }
}
