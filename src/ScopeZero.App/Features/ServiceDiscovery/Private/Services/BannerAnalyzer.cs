using System.Text.Json;

namespace ScopeZero.App.Features.ServiceDiscovery;

internal sealed class BannerAnalyzer : IBannerAnalyzer
{
    public string? Identify(string? line)
    {
        if (line is null) return null;
        if (line.StartsWith("SSH-", StringComparison.Ordinal)) return "SSH";
        if (TryNatsInfo(line, out _)) return "NATS";
        if (line.StartsWith("* OK", StringComparison.OrdinalIgnoreCase)) return "IMAP";
        if (line.StartsWith("+OK", StringComparison.OrdinalIgnoreCase)) return "POP3";
        if (line.StartsWith("220", StringComparison.Ordinal))
        {
            if (line.Contains("SMTP", StringComparison.OrdinalIgnoreCase)) return "SMTP";
            if (line.Contains("FTP", StringComparison.OrdinalIgnoreCase)) return "FTP";
        }

        return null;
    }

    public bool TryNatsInfo(string? line, out bool tlsAdvertised)
    {
        tlsAdvertised = false;
        if (line?.StartsWith("INFO ", StringComparison.Ordinal) != true) return false;
        try
        {
            using var info = JsonDocument.Parse(line.AsMemory(5));
            var root = info.RootElement;
            if (root.ValueKind != JsonValueKind.Object
                || !root.TryGetProperty("server_id", out var id)
                || id.ValueKind != JsonValueKind.String) return false;
            tlsAdvertised = (root.TryGetProperty("tls_required", out var required) && required.ValueKind == JsonValueKind.True)
                || (root.TryGetProperty("tls_available", out var available) && available.ValueKind == JsonValueKind.True);
            return true;
        }
        catch (JsonException)
        {
            return false;
        }
    }

    public void AddDetails(string? banner, string? service, List<string> details)
    {
        if (banner is null) return;
        if (service == "NATS")
        {
            using var info = JsonDocument.Parse(banner.AsMemory(5));
            foreach (var (property, label) in new[] { ("server_name", "NATS server"), ("version", "NATS version") })
            {
                if (info.RootElement.TryGetProperty(property, out var value) && value.ValueKind == JsonValueKind.String)
                {
                    ProbeDetails.Add(details, label, value.GetString() ?? string.Empty);
                }
            }

            return;
        }

        foreach (var line in banner.Split('\n', StringSplitOptions.RemoveEmptyEntries).Take(10))
        {
            ProbeDetails.Add(details, "Banner", line.TrimEnd('\r'));
        }
    }
}
