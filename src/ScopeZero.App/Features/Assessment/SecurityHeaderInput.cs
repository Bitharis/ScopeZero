namespace ScopeZero.App.Features.Assessment;

/// <summary>An HTTP response to evaluate for security header configuration.</summary>
/// <param name="Url">The URL that was requested; its scheme decides whether HTTPS-only checks apply.</param>
/// <param name="Headers">Response headers, with repeated headers listed once per value.</param>
/// <param name="RequestOrigin">The Origin header sent with the CORS request, used to detect reflected CORS origins.</param>
/// <param name="CorsHeaders">
/// Response headers from a separate request that carried <paramref name="RequestOrigin"/>. When set, CORS is graded from
/// these headers only, so a foreign Origin never affects the baseline <paramref name="Headers"/>.
/// </param>
public sealed record SecurityHeaderInput(
    Uri Url,
    IReadOnlyList<KeyValuePair<string, string>> Headers,
    string? RequestOrigin = null,
    IReadOnlyList<KeyValuePair<string, string>>? CorsHeaders = null);
