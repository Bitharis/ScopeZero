namespace ScopeZero.Core.Security;

/// <summary>Ranks how much attention a security finding needs.</summary>
public enum FindingSeverity
{
    Info,
    Low,
    Medium,
    High,
}

/// <summary>Describes one security observation produced by an analyzer.</summary>
/// <param name="Key">Stable identifier used to compare findings between runs.</param>
/// <param name="Severity">How much attention the finding needs.</param>
/// <param name="Summary">Short, human-readable description.</param>
/// <param name="Evidence">Supporting detail. Must never contain secret values in clear text.</param>
public sealed record SecurityFinding(string Key, FindingSeverity Severity, string Summary, string Evidence);
