using System.Text.Json;
using ScopeZero.App.Shell;

namespace ScopeZero.App.Features.Assessment;

internal sealed class AssessmentJsonReport : IReportRenderer<AssessmentRun>
{
    private static readonly JsonSerializerOptions Options = new() { WriteIndented = true };

    public string FileExtension => ".json";

    public string Render(AssessmentRun run) => JsonSerializer.Serialize(run, Options);
}
