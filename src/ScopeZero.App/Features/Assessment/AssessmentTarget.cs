namespace ScopeZero.App.Features.Assessment;

/// <summary>Represents a validated host or URL assessment target.</summary>
public sealed record AssessmentTarget(string Original, string Host, Uri? WebUri, int TlsPort);
