namespace ScopeZero.App.Features.LogViewer;

/// <summary>Reads complete lines from log files that may be actively written.</summary>
internal sealed class LogReader : ILogReader
{
    /// <summary>Reads the last <paramref name="maxLines"/> lines without loading the whole file.</summary>
    public async Task<(IReadOnlyList<string> Lines, long EndOffset)> ReadTailAsync(
        string path, int maxLines, CancellationToken ct = default)
    {
        await using var stream = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
        var length = stream.Length;
        var window = Math.Min(length, 4L * 1024 * 1024);
        stream.Seek(length - window, SeekOrigin.Begin);

        using var reader = new StreamReader(stream);
        var all = new List<string>();
        string? line;
        while ((line = await reader.ReadLineAsync(ct).ConfigureAwait(false)) is not null)
        {
            all.Add(line);
        }

        // First line of a mid-file window is likely partial.
        if (window < length && all.Count > 0)
        {
            all.RemoveAt(0);
        }

        return (all.Count > maxLines ? all[^maxLines..] : all, length);
    }

    /// <summary>Reads lines appended after <paramref name="offset"/>; resets if the file was truncated.</summary>
    public async Task<(IReadOnlyList<string> Lines, long NewOffset)> ReadAppendedAsync(
        string path, long offset, CancellationToken ct = default)
    {
        await using var stream = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
        if (stream.Length < offset)
        {
            offset = 0;
        }

        stream.Seek(offset, SeekOrigin.Begin);
        using var reader = new StreamReader(stream);
        var lines = new List<string>();
        string? line;
        while ((line = await reader.ReadLineAsync(ct).ConfigureAwait(false)) is not null)
        {
            lines.Add(line);
        }

        return (lines, stream.Length);
    }
}
