using System.Text;
using ScopeZero.App.Shell;

namespace ScopeZero.App.Features.Assessment;

internal sealed class AssessmentRunRenderer : IResultRenderer<AssessmentRun>
{
    public string Render(AssessmentRun run)
    {
        var sb = new StringBuilder();
        sb.AppendLine($"Assessment: {run.AssessmentName}");
        sb.AppendLine($"Started: {run.StartedAt.LocalDateTime:G}   Finished: {run.FinishedAt.LocalDateTime:G}");
        sb.AppendLine($"Scope: {string.Join("; ", run.Scope)}");
        sb.AppendLine($"Findings: {run.Findings.Count(f => f.Severity == "Error")} errors, {run.Findings.Count(f => f.Severity == "Warning")} warnings, {run.Findings.Count(f => f.Severity == "High")} high, {run.Findings.Count(f => f.Severity == "Medium")} medium, {run.Findings.Count(f => f.Severity == "Low")} low, {run.Findings.Count(f => f.Severity == "Info")} info");
        sb.AppendLine();
        FindingText.Append(sb, run.Findings);
        return sb.ToString();
    }
}
