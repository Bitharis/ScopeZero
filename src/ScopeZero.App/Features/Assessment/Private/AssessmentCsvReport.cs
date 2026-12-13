using System.Text;
using ScopeZero.App.Shell;

namespace ScopeZero.App.Features.Assessment;

internal sealed class AssessmentCsvReport : IReportRenderer<AssessmentRun>
{
    public string FileExtension => ".csv";

    public string Render(AssessmentRun run)
    {
        var sb = new StringBuilder("Target,Check,Severity,Summary,Evidence\r\n");
        foreach (var f in run.Findings)
        {
            sb.AppendJoin(',', new[] { f.Target, f.Check, f.Severity, f.Summary, f.Evidence }.Select(Escape)).Append("\r\n");
        }

        return sb.ToString();
    }

    private static string Escape(string value) =>
        value.AsSpan().IndexOfAny(",\"\r\n") >= 0 ? $"\"{value.Replace("\"", "\"\"")}\"" : value;
}
