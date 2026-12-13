using System.Text;

namespace ScopeZero.App.Features.ServiceDiscovery;

internal sealed class WireIo : IWireIo
{
    private const int MaxLineLength = 4096;

    public async Task<string> ReadReplyAsync(Stream stream, string code, CancellationToken ct, bool multiline = false)
    {
        var reply = new StringBuilder();
        for (var i = 0; i < 100; i++)
        {
            var line = await ReadLineAsync(stream, ct).ConfigureAwait(false);
            if (line is null) break;
            reply.AppendLine(line);
            if (multiline)
            {
                if (line.StartsWith(code + " ", StringComparison.Ordinal)) break;
            }
            else if (line.StartsWith(code + "-", StringComparison.Ordinal))
            {
                multiline = true;
            }
            else break;
        }

        return reply.ToString();
    }

    public async Task<string?> ReadTaggedReplyAsync(Stream stream, string tag, CancellationToken ct)
    {
        for (var i = 0; i < 100; i++)
        {
            var line = await ReadLineAsync(stream, ct).ConfigureAwait(false);
            if (line is null || line.StartsWith(tag, StringComparison.OrdinalIgnoreCase)) return line;
        }

        return null;
    }

    public Task WriteAsync(Stream stream, string data, CancellationToken ct) =>
        stream.WriteAsync(Encoding.ASCII.GetBytes(data), ct).AsTask();

    public async Task<string?> ReadLineWithTimeoutAsync(Stream stream, TimeSpan timeout, CancellationToken ct)
    {
        using var limit = CancellationTokenSource.CreateLinkedTokenSource(ct);
        limit.CancelAfter(timeout);
        try { return await ReadLineAsync(stream, limit.Token).ConfigureAwait(false); }
        catch (OperationCanceledException) when (!ct.IsCancellationRequested) { return null; }
        catch (IOException) { return null; }
    }

    public async Task<string> ReadReplyWithTimeoutAsync(Stream stream, string code, TimeSpan timeout, CancellationToken ct)
    {
        using var limit = CancellationTokenSource.CreateLinkedTokenSource(ct);
        limit.CancelAfter(timeout);
        try { return await ReadReplyAsync(stream, code, limit.Token, multiline: true).ConfigureAwait(false); }
        catch (OperationCanceledException) when (!ct.IsCancellationRequested) { return string.Empty; }
        catch (IOException) { return string.Empty; }
    }

    public async Task<string?> ReadLineAsync(Stream stream, CancellationToken ct)
    {
        var bytes = new byte[MaxLineLength];
        var count = 0;
        while (count < bytes.Length)
        {
            var read = await stream.ReadAsync(bytes.AsMemory(count, 1), ct).ConfigureAwait(false);
            if (read == 0) break;
            if (bytes[count++] == '\n') break;
        }

        return count == 0 ? null : Encoding.ASCII.GetString(bytes, 0, count).TrimEnd('\r', '\n');
    }
}
