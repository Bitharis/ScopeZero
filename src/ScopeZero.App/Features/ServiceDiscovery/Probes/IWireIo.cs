namespace ScopeZero.App.Features.ServiceDiscovery;

/// <summary>Bounded line- and reply-oriented text I/O shared by the protocol probes.</summary>
public interface IWireIo
{
    Task<string?> ReadLineAsync(Stream stream, CancellationToken ct);

    Task<string?> ReadLineWithTimeoutAsync(Stream stream, TimeSpan timeout, CancellationToken ct);

    /// <summary>Reads an SMTP/FTP style reply, following continuation lines.</summary>
    Task<string> ReadReplyAsync(Stream stream, string code, CancellationToken ct, bool multiline = false);

    Task<string> ReadReplyWithTimeoutAsync(Stream stream, string code, TimeSpan timeout, CancellationToken ct);

    /// <summary>Reads lines until one starts with the IMAP-style tag.</summary>
    Task<string?> ReadTaggedReplyAsync(Stream stream, string tag, CancellationToken ct);

    Task WriteAsync(Stream stream, string data, CancellationToken ct);
}
