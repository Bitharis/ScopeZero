using System.Text;
using ScopeZero.Core.Security;

namespace ScopeZero.App.Shell;

/// <summary>Formats security findings consistently across features, most severe first.</summary>
internal static class SecurityFindingFormatter
{
    internal static void Append(StringBuilder sb, IEnumerable<SecurityFinding> findings, string indent = "")
    {
        foreach (var finding in findings.OrderByDescending(f => f.Severity).ThenBy(f => f.Key, StringComparer.Ordinal))
        {
            sb.AppendLine($"{indent}[{finding.Severity}] {finding.Summary}");
            sb.AppendLine($"{indent}  {finding.Evidence}");
        }
    }
}
