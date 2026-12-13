using System.Text.RegularExpressions;

namespace ScopeZero.App.Features.LogViewer;

/// <summary>Filters log lines using text or a bounded regular expression.</summary>
public sealed class LogFilter
{
    private readonly Regex? _regex;
    private readonly string _text;
    private readonly bool _invert;

    /// <summary>Initializes a log-line filter.</summary>
    public LogFilter(string pattern, bool useRegex, bool ignoreCase = true, bool invert = false)
    {
        _text = pattern;
        _invert = invert;
        if (useRegex && pattern.Length > 0)
        {
            _regex = new Regex(pattern,
                ignoreCase ? RegexOptions.IgnoreCase : RegexOptions.None,
                TimeSpan.FromMilliseconds(100));
        }

        IgnoreCase = ignoreCase;
    }

    private bool IgnoreCase { get; }

    /// <summary>Determines whether a log line matches the filter.</summary>
    public bool Matches(string line)
    {
        if (_text.Length == 0)
        {
            return true;
        }

        bool hit;
        try
        {
            hit = _regex is not null
                ? _regex.IsMatch(line)
                : line.Contains(_text, IgnoreCase ? StringComparison.OrdinalIgnoreCase : StringComparison.Ordinal);
        }
        catch (RegexMatchTimeoutException)
        {
            hit = false;
        }

        return hit != _invert;
    }
}
