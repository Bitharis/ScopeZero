using System.Text;
using ScopeZero.App.Shell;

namespace ScopeZero.App.Features.Assessment;

internal sealed class AssessmentMarkdownReport : IReportRenderer<AssessmentRun>
{
    public string FileExtension => ".md";

    public string Render(AssessmentRun run)
    {
        var sb = new StringBuilder();
        sb.AppendLine($"# Assessment: {run.AssessmentName}").AppendLine();
        sb.AppendLine($"- Started: {run.StartedAt:u}");
        sb.AppendLine($"- Finished: {run.FinishedAt:u}");
        sb.AppendLine($"- Scope: {string.Join(", ", run.Scope)}").AppendLine();
        sb.AppendLine("| Severity | Target | Check | Summary | Evidence |").AppendLine("|---|---|---|---|---|");
        foreach (var f in run.Findings)
        {
            sb.AppendLine($"| {Cell(f.Severity)} | {Cell(f.Target)} | {Cell(f.Check)} | {Cell(f.Summary)} | {Cell(f.Evidence)} |");
        }

        return sb.ToString();
    }

    private static string Cell(string value) =>
        value.Replace("|", "\\|").Replace("\r", string.Empty).Replace("\n", "<br>");
}
