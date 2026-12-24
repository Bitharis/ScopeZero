using System.Net;
using ScopeZero.App.Features.PortScan;

namespace ScopeZero.App.Features.ServiceDiscovery;

/// <summary>Scans ports in parallel, delegating each port to the TCP and UDP probers.</summary>
internal sealed class ServiceDiscovery(ITcpServiceProber tcp, IUdpServiceProber udp) : IServiceDiscovery
{
    /// <summary>Scans the selected ports, reporting open TCP ports and identified UDP services.</summary>
    public async Task<ServiceSummary> ScanAsync(
        IPAddress address, IReadOnlyList<int> ports, string transport, bool active, TimeSpan timeout,
        IProgress<ServiceResult>? progress = null, CancellationToken ct = default, DiscoveryOptions? options = null)
    {
        ArgumentNullException.ThrowIfNull(address);
        ArgumentNullException.ThrowIfNull(ports);
        options ??= DiscoveryOptions.Default;
        if (transport is not ("tcp" or "udp" or "both") || (!active && transport != "tcp"))
        {
            throw new ArgumentException("Invalid transport or mode.", nameof(transport));
        }

        if (timeout < TimeSpan.FromMilliseconds(100) || timeout > TimeSpan.FromSeconds(60))
        {
            throw new ArgumentOutOfRangeException(nameof(timeout));
        }

        if (ports.Any(port => port is < 1 or > 65535))
        {
            throw new ArgumentOutOfRangeException(nameof(ports));
        }

        if (options.Parallelism is < 1 or > TimingProfile.ParallelismLimit
            || options.ScanDelay < TimeSpan.Zero || options.MaxJitter < TimeSpan.Zero)
        {
            throw new ArgumentOutOfRangeException(nameof(options));
        }

        var order = ports.ToArray();
        if (options.RandomizeOrder)
        {
            Random.Shared.Shuffle(order);
        }

        var pacer = new ScanPacer(options.ScanDelay, options.MaxJitter);
        var tcpOpen = 0;
        var udpIdentified = 0;
        await Parallel.ForEachAsync(order, new ParallelOptions
        {
            MaxDegreeOfParallelism = options.Parallelism,
            CancellationToken = ct,
        }, async (port, token) =>
        {
            await pacer.WaitAsync(token).ConfigureAwait(false);
            if (transport is "tcp" or "both")
            {
                var result = await tcp.ProbeAsync(address, port, active, timeout, token).ConfigureAwait(false);
                if (result is not null)
                {
                    Interlocked.Increment(ref tcpOpen);
                    progress?.Report(result);
                }
            }

            if (transport is "udp" or "both")
            {
                var result = await udp.ProbeAsync(new ProbeTarget(address, port, timeout), token).ConfigureAwait(false);
                if (result is not null)
                {
                    Interlocked.Increment(ref udpIdentified);
                    progress?.Report(result);
                }
            }
        }).ConfigureAwait(false);

        return new ServiceSummary(tcpOpen, udpIdentified);
    }
}
