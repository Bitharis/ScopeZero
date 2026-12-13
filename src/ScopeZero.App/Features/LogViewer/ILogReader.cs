namespace ScopeZero.App.Features.LogViewer;

/// <summary>Reads complete lines from log files that may be actively written.</summary>
public interface ILogReader
{
    /// <summary>Reads the last <paramref name="maxLines"/> lines without loading the whole file.</summary>
    Task<(IReadOnlyList<string> Lines, long EndOffset)> ReadTailAsync(
        string path, int maxLines, CancellationToken ct = default);

    /// <summary>Reads lines appended after <paramref name="offset"/>; resets if the file was truncated.</summary>
    Task<(IReadOnlyList<string> Lines, long NewOffset)> ReadAppendedAsync(
        string path, long offset, CancellationToken ct = default);
}
