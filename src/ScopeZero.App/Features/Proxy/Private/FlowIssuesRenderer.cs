using System.Text;
using ScopeZero.App.Shell;

namespace ScopeZero.App.Features.Proxy;

/// <summary>Formats passive scan issues, most severe first.</summary>
internal sealed class FlowIssuesRenderer : IResultRenderer<IReadOnlyList<FlowIssue>>
{
    public string Render(IReadOnlyList<FlowIssue> issues)
    {
        var sb = new StringBuilder();
        sb.AppendLine($"--- PASSIVE SCAN ({issues.Count} issue(s); secrets are masked)");
        if (issues.Count == 0)
        {
            sb.AppendLine("No issues detected.");
            return sb.ToString();
        }

        foreach (var issue in issues.OrderByDescending(i => i.Finding.Severity).ThenBy(i => i.FlowId))
        {
            sb.AppendLine($"#{issue.FlowId,-4} [{issue.Finding.Severity}] {issue.Finding.Summary}");
            sb.AppendLine($"      {issue.Method} {issue.Url}");
            sb.AppendLine($"      {issue.Finding.Evidence}");
        }

        return sb.ToString();
    }
}
