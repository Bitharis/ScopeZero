using System.Text;
using ScopeZero.App.Shell;

namespace ScopeZero.App.Features.Assessment;

internal sealed class SavedAssessmentsRenderer : IResultRenderer<IReadOnlyList<SavedAssessment>>
{
    public string Render(IReadOnlyList<SavedAssessment> saved)
    {
        if (saved.Count == 0)
        {
            return "No saved assessments yet.";
        }

        var sb = new StringBuilder("Saved assessments:\n");
        foreach (var (definition, count) in saved)
        {
            sb.AppendLine($"- {definition.Name}: {definition.Targets.Count} targets, {definition.Ports.Count} ports, {count} saved run(s)");
            foreach (var target in definition.Targets)
            {
                sb.AppendLine($"    {target}");
            }
        }

        return sb.ToString();
    }
}
