namespace ScopeZero.App.Features.Assessment;

/// <summary>Attributes of one Set-Cookie header. The cookie value is deliberately not kept.</summary>
internal sealed record SetCookieHeader(string Name, bool Secure, bool HttpOnly, string? SameSite, string? Path, string? Domain)
{
    /// <summary>Parses a Set-Cookie header value into its name and attributes.</summary>
    internal static SetCookieHeader Parse(string header)
    {
        var parts = header.Split(';', StringSplitOptions.TrimEntries);
        var name = parts[0].Split('=', 2)[0].Trim();
        bool secure = false, httpOnly = false;
        string? sameSite = null, path = null, domain = null;
        foreach (var attribute in parts.Skip(1))
        {
            var pair = attribute.Split('=', 2, StringSplitOptions.TrimEntries);
            var value = pair.Length > 1 ? pair[1] : string.Empty;
            switch (pair[0].ToUpperInvariant())
            {
                case "SECURE":
                    secure = true;
                    break;
                case "HTTPONLY":
                    httpOnly = true;
                    break;
                case "SAMESITE":
                    sameSite = value;
                    break;
                case "PATH":
                    path = value;
                    break;
                case "DOMAIN":
                    domain = value;
                    break;
            }
        }

        return new SetCookieHeader(name, secure, httpOnly, sameSite, path, domain);
    }

    /// <summary>Summarizes the security-relevant attributes for use as evidence.</summary>
    internal string Flags => $"Secure: {Secure}; HttpOnly: {HttpOnly}; SameSite: {SameSite ?? "missing"}";
}
