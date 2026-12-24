using System.Net;
using System.Net.Sockets;
using System.Threading.Channels;

namespace ScopeZero.App.Features.PortScan;

/// <summary>Parses port specifications and performs adaptive TCP connect scans.</summary>
internal sealed class PortScanner : IPortScanner
{
    /// <summary>Parses comma- or space-separated ports and port ranges.</summary>
    public IReadOnlyList<int> ParsePorts(string portRangeString)
    {
        var ports = new SortedSet<int>();
        foreach (var part in portRangeString.Split([',', ' '], StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries))
        {
            var dash = part.IndexOf('-', StringComparison.Ordinal);
            if (dash > 0 && int.TryParse(part[..dash], out var from) && int.TryParse(part[(dash + 1)..], out var to))
            {
                if (from < 1 || to > 65535 || from > to)
                {
                    throw new FormatException($"Invalid port range '{part}'.");
                }

                for (var p = from; p <= to; p++)
                {
                    ports.Add(p);
                }
            }
            else if (int.TryParse(part, out var single) && single is >= 1 and <= 65535)
            {
                ports.Add(single);
            }
            else
            {
                throw new FormatException($"Invalid port '{part}'.");
            }
        }

        return [.. ports];
    }

    /// <summary>Scans ports with adaptive timing and returns results ordered by port.</summary>
    public async Task<IReadOnlyList<PortResult>> ScanAsync(
        string host,
        IReadOnlyList<int> ports,
        PortScanOptions options,
        IProgress<PortResult>? progress = null,
        CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(ports);
        ArgumentNullException.ThrowIfNull(options);
        options.Timing.Validate();
        ValidatePortRangeInput(ports);

        IPAddress address = await TcpConnect.ResolveAsync(host, ct).ConfigureAwait(false);
        AdaptiveTiming timing = new AdaptiveTiming(options.Timing);
        ScanPacer pacer = new ScanPacer(options.Timing.ScanDelay, options.Timing.MaxJitter, options.Timing.MaxRate);
        int[] portsArrayUnSorted = ports.Distinct().ToArray();
        if (options.RandomizeOrder)
        {
            Random.Shared.Shuffle(portsArrayUnSorted);
        }

        Queue<int> portsRangeQueue = new Queue<int>(portsArrayUnSorted);
        Queue<(int Port, int Attempt)> retries = new Queue<(int Port, int Attempt)>();
        Channel<Attempt> replies = Channel.CreateUnbounded<Attempt>(new UnboundedChannelOptions { SingleReader = true });
        List<PortResult> results = new List<PortResult>(portsArrayUnSorted.Length);
        int running = 0;
        using CancellationTokenSource stop = CancellationTokenSource.CreateLinkedTokenSource(ct);

        // A pending pacing wait already holds a reserved time slot, and a pending reply wait must not be
        // duplicated, so both are kept across iterations until they complete.
        Task? pacing = null;
        Task<bool>? replyReady = null;
        try
        {
            while (portsRangeQueue.Count > 0 || retries.Count > 0 || running > 0)
            {
                while (replies.Reader.TryRead(out var reply))
                {
                    running--;
                    HandleReply(reply);
                }

                bool canLaunch = running < timing.Window && (retries.Count > 0 || portsRangeQueue.Count > 0);
                if (canLaunch)
                {
                    pacing ??= pacer.WaitAsync(stop.Token);
                    if (pacing.IsCompleted)
                    {
                        await pacing.ConfigureAwait(false);
                        pacing = null;
                        var (port, attempt) = retries.Count > 0 ? retries.Dequeue() : (portsRangeQueue.Dequeue(), 0);
                        running++;
                        _ = SendAsync(address, port, attempt, timing.Timeout, replies.Writer, stop.Token);
                        continue;
                    }
                }

                if (running == 0 && !canLaunch)
                {
                    continue;
                }

                replyReady ??= replies.Reader.WaitToReadAsync(stop.Token).AsTask();
                if (canLaunch)
                {
                    await Task.WhenAny(pacing!, replyReady).ConfigureAwait(false);
                }
                else
                {
                    await replyReady.ConfigureAwait(false);
                }

                if (replyReady.IsCompleted)
                {
                    await replyReady.ConfigureAwait(false);
                    replyReady = null;
                }
            }
        }
        finally
        {
            await stop.CancelAsync().ConfigureAwait(false);
        }

        return [.. results.OrderBy(r => r.Port)];

        void HandleReply(Attempt reply)
        {
            if (reply.State is { } state)
            {
                if (state == PortState.ResourceExhaustion)
                {
                    throw new InvalidOperationException("Resource exhaustion encountered during port scan.");
                }

                // Unreachable and access-denied errors may come from a router or the local firewall,
                // so only replies from the target itself feed the round-trip estimate.
                if (state != PortState.Filtered)
                {
                    timing.OnReply(reply.Elapsed, reply.Number);
                }

                Complete(new PortResult(reply.Port, state, reply.Elapsed, reply.Number + 1));
            }
            else if (reply.Number < timing.AllowedRetries)
            {
                retries.Enqueue((reply.Port, reply.Number + 1));
            }
            else
            {
                Complete(new PortResult(reply.Port, PortState.Filtered, reply.Elapsed, reply.Number + 1));
            }
        }

        void Complete(PortResult result)
        {
            results.Add(result);
            progress?.Report(result);
        }
    }

    /// <summary>Probes one port, retrying once within <paramref name="timeout"/> if there is no answer.</summary>
    public async Task<PortResult> ProbeAsync(string host, int port, TimeSpan timeout, CancellationToken ct)
    {
        IPAddress address;
        try
        {
            address = await TcpConnect.ResolveAsync(host, ct).ConfigureAwait(false);
        }
        catch (SocketException)
        {
            ct.ThrowIfCancellationRequested();
            return new PortResult(port, PortState.Filtered, TimeSpan.Zero, 0);
        }

        var perAttempt = timeout / 2;
        var elapsed = TimeSpan.Zero;
        for (var attempt = 1; attempt <= 2; attempt++)
        {
            var (state, took) = await TcpConnect.AttemptAsync(address, port, perAttempt, ct).ConfigureAwait(false);
            elapsed += took;
            if (state is { } known)
            {
                return new PortResult(port, known, elapsed, attempt);
            }
        }

        return new PortResult(port, PortState.Filtered, elapsed, 2);
    }

    private static void ValidatePortRangeInput(IReadOnlyList<int> ports)
    {
        if (ports.Any(p => p is < 1 or > 65535))
        {
            throw new ArgumentOutOfRangeException(nameof(ports));
        }
    }

    private static async Task SendAsync(
        IPAddress address, int port, int attempt, TimeSpan timeout, ChannelWriter<Attempt> replies, CancellationToken ct)
    {
        try
        {
            var (state, elapsed) = await TcpConnect.AttemptAsync(address, port, timeout, ct).ConfigureAwait(false);
            replies.TryWrite(new Attempt(port, attempt, state, elapsed));
        }
        catch (OperationCanceledException)
        {
            // The scan was stopped; nobody is reading replies any more.
        }
    }

    private readonly record struct Attempt(int Port, int Number, PortState? State, TimeSpan Elapsed);
}
