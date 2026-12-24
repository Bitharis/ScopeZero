using System.Diagnostics;
using ScopeZero.App.Shell;

namespace ScopeZero.App.Features.PortScan;

/// <summary>Provides the interactive interface for TCP port scanning.</summary>
public sealed class PortScanView : FeatureView
{
    private const string Auto = "auto";

    public PortScanView(IPortScanner scanner, IResultRenderer<PortResult> renderer, Action<Action>? dispatch = null) : base(dispatch)
    {
        var host = AddField("Host", "127.0.0.1");
        var ports = AddField("Ports", "22,80,443,8080");
        var timing = AddField("Timing", "T3");
        var parallel = AddField("Max parallel", Auto);
        var rate = AddField("Max rate/s", Auto);
        var delay = AddField("Delay (ms)", Auto);
        var jitter = AddField("Jitter (ms)", Auto);
        var retries = AddField("Max retries", Auto);
        var timeout = AddField("Max timeout ms", Auto);
        var random = AddField("Random order", "y");
        AddButton("Scan", async ct =>
        {
            IReadOnlyList<int> list;
            PortScanOptions options;
            try
            {
                list = scanner.ParsePorts(ports.Text);
                options = ReadOptions(timing.Text, parallel.Text, rate.Text, delay.Text, jitter.Text, retries.Text,
                    timeout.Text, random.Text);
            }
            catch (FormatException ex)
            {
                SetOutput(ex.Message);
                return;
            }

            var order = options.RandomizeOrder ? "random" : "ascending";
            SetOutput($"Scanning {list.Count} port(s) on {host.Text.Trim()} ({options.Timing.Name} timing, {order} order)...\n");
            var progress = new Progress<PortResult>(r =>
            {
                if (r.Open)
                {
                    AppendOutput(renderer.Render(r));
                }
            });
            var sw = Stopwatch.StartNew();
            var results = await scanner.ScanAsync(host.Text.Trim(), list, options, progress, ct);
            AppendOutput($"Done in {sw.Elapsed.TotalSeconds:F1} s. {Count(PortState.Open)} open, {Count(PortState.Closed)} closed, " +
                $"{Count(PortState.Filtered)} filtered of {results.Count}.\n");

            int Count(PortState state) => results.Count(r => r.State == state);
        });
        AddStopButton();
        Build();
    }

    /// <inheritdoc />
    public override string FeatureName => "Port scan";

    /// <summary>Builds scan options from a timing preset and optional overrides ("auto" keeps the preset value).</summary>
    internal static PortScanOptions ReadOptions(
        string timing, string parallel, string rate, string delay, string jitter, string retries, string maxTimeout, string random)
    {
        var profile = TimingProfile.Parse(timing);
        if (Optional(parallel, "Max parallel", 1, TimingProfile.ParallelismLimit) is { } p)
        {
            profile = profile with { MaxParallelism = p, InitialParallelism = Math.Min(profile.InitialParallelism, p) };
        }

        if (Optional(rate, "Max rate/s", 1, 1_000_000) is { } r)
        {
            profile = profile with { MaxRate = r };
        }

        if (Optional(delay, "Delay (ms)", 0, 3_600_000) is { } d)
        {
            profile = profile with { ScanDelay = TimeSpan.FromMilliseconds(d) };
        }

        if (Optional(jitter, "Jitter (ms)", 0, 3_600_000) is { } j)
        {
            profile = profile with { MaxJitter = TimeSpan.FromMilliseconds(j) };
        }

        if (Optional(retries, "Max retries", 0, TimingProfile.RetryLimit) is { } n)
        {
            profile = profile with { MaxRetries = n };
        }

        if (Optional(maxTimeout, "Max timeout ms", 1, 60_000) is { } t)
        {
            var max = TimeSpan.FromMilliseconds(t);
            profile = profile with
            {
                MaxTimeout = max,
                MinTimeout = profile.MinTimeout < max ? profile.MinTimeout : max,
                InitialTimeout = profile.InitialTimeout < max ? profile.InitialTimeout : max,
            };
        }

        var randomize = random.Trim().ToLowerInvariant() switch
        {
            "y" or "yes" or "true" or "" => true,
            "n" or "no" or "false" => false,
            _ => throw new FormatException("Random order must be y or n."),
        };
        return new PortScanOptions(profile, randomize);
    }

    private static int? Optional(string text, string label, int min, int max)
    {
        var value = text.Trim();
        if (value.Length == 0 || value.Equals(Auto, StringComparison.OrdinalIgnoreCase))
        {
            return null;
        }

        return int.TryParse(value, out var number) && number >= min && number <= max
            ? number
            : throw new FormatException($"{label} must be '{Auto}' or a whole number from {min} to {max}.");
    }
}
