using ScopeZero.Core.Security;

namespace ScopeZero.App.Features.Assessment;

/// <summary>Evaluates HTTP response security headers and cookies without network access.</summary>
public interface ISecurityHeaderAnalyzer
{
    /// <summary>Returns findings for missing or weakly configured security headers and cookies.</summary>
    IReadOnlyList<SecurityFinding> Analyze(SecurityHeaderInput input);
}
