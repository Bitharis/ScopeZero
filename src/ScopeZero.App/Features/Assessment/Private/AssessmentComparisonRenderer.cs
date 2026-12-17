using System.Text;
using ScopeZero.App.Shell;

namespace ScopeZero.App.Features.Assessment;

internal sealed class AssessmentComparisonRenderer : IResultRenderer<AssessmentComparison>
{
    public string Render(AssessmentComparison comparison)
    {
        var (previous, current, difference) = comparison;
        var sb = new StringBuilder($"Comparing {previous.StartedAt.LocalDateTime:G} with {current.StartedAt.LocalDateTime:G}\n");
        sb.AppendLine($"New findings: {difference.NewFindings.Count}; resolved: {difference.ResolvedFindings.Count}\n");
        if (difference.NewFindings.Count > 0)
        {
            sb.AppendLine("NEW:");
            FindingText.Append(sb, difference.NewFindings);
        }

        if (difference.ResolvedFindings.Count > 0)
        {
            sb.AppendLine("RESOLVED:");
            FindingText.Append(sb, difference.ResolvedFindings);
        }

        if (difference.NewFindings.Count == 0 && difference.ResolvedFindings.Count == 0)
        {
            sb.AppendLine("No findings changed.");
        }

        return sb.ToString();
    }
}
