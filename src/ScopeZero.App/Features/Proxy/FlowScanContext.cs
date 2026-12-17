namespace ScopeZero.App.Features.Proxy;

/// <summary>A captured flow prepared once for passive checks, with its response body decoded to text.</summary>
/// <param name="Flow">The captured flow.</param>
/// <param name="Uri">The parsed request URL, or null when it is not an absolute URL.</param>
/// <param name="ResponseText">Decoded textual response body, or empty when the body is binary or absent.</param>
public sealed record FlowScanContext(CapturedFlow Flow, Uri? Uri, string ResponseText)
{
    /// <summary>Gets the first request header with the given name.</summary>
    public string? RequestHeader(string name) => Find(Flow.RequestHeaders, name);

    /// <summary>Gets the first response header with the given name.</summary>
    public string? ResponseHeader(string name) => Find(Flow.ResponseHeaders, name);

    /// <summary>Whether the response Content-Type contains any of the given fragments.</summary>
    public bool ResponseContentTypeContains(params string[] fragments) =>
        ResponseHeader("Content-Type") is { } type && fragments.Any(f => type.Contains(f, StringComparison.OrdinalIgnoreCase));

    private static string? Find(IReadOnlyList<KeyValuePair<string, string>> headers, string name) =>
        headers.FirstOrDefault(h => h.Key.Equals(name, StringComparison.OrdinalIgnoreCase)).Value;
}
