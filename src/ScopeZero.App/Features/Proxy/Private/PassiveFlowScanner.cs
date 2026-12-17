using System.Text;
using System.Text.RegularExpressions;

namespace ScopeZero.App.Features.Proxy;

/// <summary>Decodes each flow once and runs all registered passive checks against it.</summary>
internal sealed class PassiveFlowScanner(IEnumerable<IFlowCheck> checks) : IFlowScanner
{
    private const int MaxScannedBytes = 1024 * 1024;
    private static readonly string[] TextualTypes = ["text", "json", "xml", "javascript", "html", "x-www-form-urlencoded"];

    private readonly IFlowCheck[] _checks = [.. checks];

    /// <inheritdoc />
    public IReadOnlyList<FlowIssue> Scan(IEnumerable<CapturedFlow> flows, CancellationToken ct = default)
    {
        var issues = new List<FlowIssue>();
        foreach (var flow in flows)
        {
            ct.ThrowIfCancellationRequested();
            var context = CreateContext(flow);
            foreach (var check in _checks)
            {
                try
                {
                    issues.AddRange(check.Inspect(context).Select(f => new FlowIssue(flow.Id, flow.Method, flow.Url, f)));
                }
                catch (RegexMatchTimeoutException)
                {
                    // Pathological bodies are skipped rather than blocking the scan.
                }
            }
        }

        return issues;
    }

    private static FlowScanContext CreateContext(CapturedFlow flow)
    {
        Uri.TryCreate(flow.Url, UriKind.Absolute, out var uri);
        var context = new FlowScanContext(flow, uri, string.Empty);
        if (flow.ResponseBody.Length == 0 || !IsTextual(context))
        {
            return context;
        }

        return context with { ResponseText = DecodeText(context, flow.ResponseBody) };
    }

    private static bool IsTextual(FlowScanContext context) =>
        context.ResponseHeader("Content-Type") is null || context.ResponseContentTypeContains(TextualTypes);

    private static string DecodeText(FlowScanContext context, byte[] body)
    {
        var bytes = FlowFormatter.Decode(context.ResponseHeader("Content-Encoding"), body, out _);
        var encoding = DetectEncoding(bytes, context.ResponseHeader("Content-Type"), out var bomLength);
        return encoding.GetString(bytes, bomLength, Math.Min(bytes.Length - bomLength, MaxScannedBytes));
    }

    // A byte-order mark wins over the declared charset, as in browsers; unknown or missing labels fall back to UTF-8.
    private static Encoding DetectEncoding(byte[] bytes, string? contentType, out int bomLength)
    {
        ReadOnlySpan<byte> span = bytes;
        (bomLength, var bom) = span switch
        {
            [0xEF, 0xBB, 0xBF, ..] => (3, Encoding.UTF8),
            [0xFF, 0xFE, 0x00, 0x00, ..] => (4, Encoding.UTF32),
            [0x00, 0x00, 0xFE, 0xFF, ..] => (4, new UTF32Encoding(bigEndian: true, byteOrderMark: true)),
            [0xFF, 0xFE, ..] => (2, Encoding.Unicode),
            [0xFE, 0xFF, ..] => (2, Encoding.BigEndianUnicode),
            _ => (0, null),
        };
        if (bom is not null)
        {
            return bom;
        }

        var charset = contentType?.Split(';', StringSplitOptions.TrimEntries)
            .Select(p => p.Split('=', 2, StringSplitOptions.TrimEntries))
            .FirstOrDefault(p => p.Length == 2 && p[0].Equals("charset", StringComparison.OrdinalIgnoreCase))?[1].Trim('"', '\'');
        try
        {
            return string.IsNullOrEmpty(charset) ? Encoding.UTF8 : Encoding.GetEncoding(charset);
        }
        catch (ArgumentException)
        {
            return Encoding.UTF8;
        }
    }
}
