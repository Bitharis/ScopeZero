namespace ScopeZero.App.Features.Assessment;

/// <summary>Validates and runs assessments, and compares their results.</summary>
public interface IAssessmentService
{
    bool TryBuildDefinition(string name, string targetsText, string portsText,
        out AssessmentDefinition definition, out string error);

    bool TryParseTarget(string input, out AssessmentTarget target, out string error);

    Task<AssessmentRun> RunAsync(AssessmentDefinition definition, IProgress<string>? progress = null,
        CancellationToken ct = default);

    AssessmentDifference Compare(AssessmentRun previous, AssessmentRun current);
}
