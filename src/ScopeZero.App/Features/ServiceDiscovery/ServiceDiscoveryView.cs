using System.Net;
using ScopeZero.App.Features.PortScan;
using ScopeZero.App.Shell;

namespace ScopeZero.App.Features.ServiceDiscovery;

/// <summary>Provides an interface for identifying services on TCP and UDP ports.</summary>
public sealed class ServiceDiscoveryView : FeatureView
{
    public ServiceDiscoveryView(IServiceDiscovery discovery, IPortScanner ports, IResultRenderer<ServiceResult> renderer, Action<Action>? dispatch = null) : base(dispatch)
    {
        var host = AddField("IP address", "127.0.0.1");
        var portField = AddField("Ports", "21-25,53,80,110,143,443,4222,6379");
        var transport = AddField("Transport", "tcp");
        var mode = AddField("Mode", "passive");
        var timeout = AddField("Timeout (ms)", "1000");
        var parallel = AddField("Parallel", DiscoveryOptions.DefaultParallelism.ToString(System.Globalization.CultureInfo.InvariantCulture));
        var delay = AddField("Delay (ms)", "0");
        var jitter = AddField("Jitter (ms)", "0");
        var random = AddField("Random order", "y");
        AddButton("Discover", async ct =>
        {
            if (!IPAddress.TryParse(host.Text.Trim(), out var address))
            {
                SetOutput("Enter a valid IPv4 or IPv6 address.");
                return;
            }

            IReadOnlyList<int> portList;
            try
            {
                portList = ports.ParsePorts(portField.Text);
            }
            catch (FormatException ex)
            {
                SetOutput(ex.Message);
                return;
            }

            if (portList.Count == 0)
            {
                SetOutput("Enter at least one port.");
                return;
            }

            var selectedTransport = transport.Text.Trim().ToLowerInvariant();
            var selectedMode = mode.Text.Trim().ToLowerInvariant();
            if (selectedTransport is not ("tcp" or "udp" or "both") || selectedMode is not ("active" or "passive"))
            {
                SetOutput("Transport must be tcp, udp or both; mode must be active or passive.");
                return;
            }

            if (selectedMode == "passive" && selectedTransport != "tcp")
            {
                SetOutput("Passive discovery supports TCP only. Select active mode for UDP.");
                return;
            }

            if (!int.TryParse(timeout.Text, out var milliseconds) || milliseconds is < 100 or > 60000)
            {
                SetOutput("Timeout must be between 100 and 60000 milliseconds.");
                return;
            }

            if (!int.TryParse(parallel.Text, out var parallelism) || parallelism is < 1 or > TimingProfile.ParallelismLimit)
            {
                SetOutput($"Parallel must be between 1 and {TimingProfile.ParallelismLimit}.");
                return;
            }

            if (!int.TryParse(delay.Text, out var delayMs) || delayMs is < 0 or > 3_600_000
                || !int.TryParse(jitter.Text, out var jitterMs) || jitterMs is < 0 or > 3_600_000)
            {
                SetOutput("Delay and jitter must be between 0 and 3600000 milliseconds.");
                return;
            }

            bool randomize;
            switch (random.Text.Trim().ToLowerInvariant())
            {
                case "y" or "yes" or "true" or "":
                    randomize = true;
                    break;
                case "n" or "no" or "false":
                    randomize = false;
                    break;
                default:
                    SetOutput("Random order must be y or n.");
                    return;
            }

            var options = new DiscoveryOptions(parallelism, TimeSpan.FromMilliseconds(delayMs), TimeSpan.FromMilliseconds(jitterMs), randomize);
            SetOutput($"Discovering {portList.Count} port(s) on {address} ({selectedTransport}, {selectedMode}).\n");
            var progress = new ScanOutput(renderer, Invoke, AppendOutput, ct);
            var summary = await discovery.ScanAsync(address, portList, selectedTransport,
                selectedMode == "active", TimeSpan.FromMilliseconds(milliseconds), progress, ct, options);
            progress.Enqueue($"Done. {summary.TcpOpen} TCP port(s) open; {summary.UdpIdentified} UDP service(s) identified.\n");
            if (selectedTransport != "tcp")
            {
                progress.Enqueue("UDP ports without a recognized response are inconclusive, not necessarily closed.\n");
            }
        });
        AddStopButton();
        Build();
    }

    /// <inheritdoc />
    public override string FeatureName => "Service discovery";

    internal sealed class ScanOutput(IResultRenderer<ServiceResult> renderer, Action<Action> invoke, Action<string> append, CancellationToken ct) : IProgress<ServiceResult>
    {
        private readonly Queue<string> _pending = new();
        private bool _scheduled;

        public void Report(ServiceResult result) => Enqueue(renderer.Render(result));

        public void Enqueue(string text)
        {
            lock (_pending)
            {
                if (ct.IsCancellationRequested) return;
                _pending.Enqueue(text);
                if (_scheduled) return;
                _scheduled = true;
            }

            invoke(Drain);
        }

        private void Drain()
        {
            while (true)
            {
                string text;
                lock (_pending)
                {
                    if (_pending.Count == 0)
                    {
                        _scheduled = false;
                        return;
                    }

                    text = _pending.Dequeue();
                }

                if (!ct.IsCancellationRequested) append(text);
            }
        }
    }
}
