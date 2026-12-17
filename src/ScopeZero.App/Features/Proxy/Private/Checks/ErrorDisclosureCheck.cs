using System.Text.RegularExpressions;
using ScopeZero.Core.Security;

namespace ScopeZero.App.Features.Proxy;

/// <summary>Flags stack traces and database error messages that reveal implementation details.</summary>
internal sealed partial class ErrorDisclosureCheck : IFlowCheck
{
    private const int MaxEvidenceChars = 160;

    private static readonly (string Id, string Summary, Regex Regex, FindingSeverity Severity)[] Patterns =
    [
        ("error:sql", "Database error message in response", SqlError(), FindingSeverity.Medium),
        ("error:stack-trace", "Stack trace in response", StackTrace(), FindingSeverity.Low),
        ("error:python", "Python traceback in response", PythonTraceback(), FindingSeverity.Low),
        ("error:php", "PHP error message in response", PhpError(), FindingSeverity.Low),
    ];

    /// <inheritdoc />
    public IEnumerable<SecurityFinding> Inspect(FlowScanContext context)
    {
        if (context.ResponseText.Length == 0)
        {
            yield break;
        }

        foreach (var (id, summary, regex, severity) in Patterns)
        {
            if (regex.Match(context.ResponseText) is { Success: true } match)
            {
                yield return new SecurityFinding(id, severity, summary, Excerpt(match.Value));
            }
        }
    }

    private static string Excerpt(string text)
    {
        var line = WhiteSpace().Replace(text, " ").Trim();
        return line.Length > MaxEvidenceChars ? line[..MaxEvidenceChars] + "..." : line;
    }

    [GeneratedRegex(@"SQLSTATE\[\w+\]|You have an error in your SQL syntax|\bORA-\d{5}\b|\bPG::\w+Error|Unclosed quotation mark after the character string|\bSQLite(?:3)?::\w+|\bsyntax error at or near\b", RegexOptions.None, 100)]
    private static partial Regex SqlError();

    // Also matches traces embedded in JSON strings, where line breaks and tabs appear as \n and \t escapes.
    [GeneratedRegex(@"\b[\w.]+(?:Exception|Error)\b[^\r\n]{0,200}?(?:\r?\n|\\r\\n|\\n)(?:\s|\\t)+at [\w.$<>`]+[.(]", RegexOptions.None, 100)]
    private static partial Regex StackTrace();

    [GeneratedRegex(@"Traceback \(most recent call last\):", RegexOptions.None, 100)]
    private static partial Regex PythonTraceback();

    [GeneratedRegex(@"\b(?:Fatal error|Parse error|Warning)(?:</b>)?:\s[^\r\n]{1,300}? on line (?:<b>)?\d+", RegexOptions.None, 100)]
    private static partial Regex PhpError();

    [GeneratedRegex(@"\s+", RegexOptions.None, 100)]
    private static partial Regex WhiteSpace();
}
