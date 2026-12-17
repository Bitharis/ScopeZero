namespace ScopeZero.App.Features.Http;

/// <summary>Sends HTTP requests and captures redirects, headers, and a bounded response body.</summary>
public interface IHttpProbeService
{
    /// <summary>Sends an HTTP request and returns the observed response chain.</summary>
    Task<HttpProbeResult> SendAsync(HttpProbeRequest request, CancellationToken ct = default);

    /// <summary>Parses newline-separated or semicolon-separated <c>Name: value</c> header entries.</summary>
    IReadOnlyDictionary<string, string> ParseHeaders(string text);
}
