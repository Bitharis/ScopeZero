using System.Text.Json;
using IsaTool.App.Shell;

namespace IsaTool.App.Features.Assessment;

internal sealed class AssessmentJsonReport : IReportRenderer<AssessmentRun>
{
    private static readonly JsonSerializerOptions Options = new() { WriteIndented = true };

    public string FileExtension => ".json";

    public string Render(AssessmentRun run) => JsonSerializer.Serialize(run, Options);
}
