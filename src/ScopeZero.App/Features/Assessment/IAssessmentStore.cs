namespace ScopeZero.App.Features.Assessment;

/// <summary>Stores and retrieves assessment definitions and runs.</summary>
public interface IAssessmentStore
{
    IReadOnlyList<AssessmentDefinition> List();

    IReadOnlyList<AssessmentRun> Runs(string name);

    void SaveDefinition(AssessmentDefinition definition);

    void SaveRun(AssessmentRun run);

    AssessmentRun? PreviousRun(string name, Guid currentId);
}
