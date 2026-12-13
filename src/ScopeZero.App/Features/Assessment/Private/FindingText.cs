using System.Text;

namespace ScopeZero.App.Features.Assessment;

internal static class FindingText
{
    internal static void Append(StringBuilder sb, IEnumerable<AssessmentFinding> findings)
    {
        foreach (var finding in findings.OrderBy(f => f.Target).ThenBy(f => f.Severity))
        {
            sb.AppendLine($"[{finding.Severity}] {finding.Target} - {finding.Summary}");
            sb.AppendLine($"  Evidence: {finding.Evidence}");
        }
    }
}
