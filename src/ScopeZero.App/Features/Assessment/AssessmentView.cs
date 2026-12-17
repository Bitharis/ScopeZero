using ScopeZero.App.Shell;

namespace ScopeZero.App.Features.Assessment;

/// <summary>Provides the interactive interface for authorized security assessments.</summary>
public sealed class AssessmentView : FeatureView
{
    private readonly IAssessmentStore _store;
    private readonly IAssessmentService _assessment;
    private AssessmentRun? _latest;

    public AssessmentView(IAssessmentService assessment, IAssessmentStore store,
        IResultRenderer<AssessmentRun> runRenderer, IResultRenderer<IReadOnlyList<SavedAssessment>> savedRenderer,
        IResultRenderer<AssessmentComparison> comparisonRenderer, IEnumerable<IReportRenderer<AssessmentRun>> reports,
        Action<Action>? dispatch = null) : base(dispatch)
    {
        _assessment = assessment;
        _store = store;
        var name = AddField("Assessment", "Company service check");
        var targets = AddField("Hosts / URLs", "https://example.com", 16);
        var ports = AddField("TCP ports", "", 16);
        var approval = AddField("Authorization", "", 16);
        var reportPath = AddField("Report file", Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.MyDocuments), "scopezero-assessment"), 16);

        bool TryDefinition(out AssessmentDefinition definition)
        {
            if (!string.Equals(approval.Text.Trim(), "I AM AUTHORIZED", StringComparison.Ordinal))
            {
                definition = new AssessmentDefinition();
                SetOutput("Before running checks, type exactly: I AM AUTHORIZED");
                return false;
            }

            if (!_assessment.TryBuildDefinition(name.Text, targets.Text, ports.Text, out definition, out var error))
            {
                SetOutput(error);
                return false;
            }

            return true;
        }

        AddButton("Save scope", _ =>
        {
            if (!_assessment.TryBuildDefinition(name.Text, targets.Text, ports.Text, out var definition, out var error))
            {
                SetOutput(error);
                return Task.CompletedTask;
            }

            _store.SaveDefinition(definition);
            SetOutput($"Saved assessment '{definition.Name}' with {definition.Targets.Count} exact target(s) and {definition.Ports.Count} selected port(s).\n\n{RenderSaved()}");
            return Task.CompletedTask;
        });
        AddButtonSameRow("Run checks", async ct =>
        {
            if (!TryDefinition(out var definition))
            {
                return;
            }

            _store.SaveDefinition(definition);
            SetOutput($"Running checks for {definition.Targets.Count} target(s)...\n");
            var progress = new Progress<string>(message => SetOutput($"Running checks for {definition.Targets.Count} target(s)...\n{message}"));
            _latest = await _assessment.RunAsync(definition, progress, ct);
            _store.SaveRun(_latest);
            SetOutput(runRenderer.Render(_latest));
        });
        AddStopButton();

        AddButton("Compare previous", _ =>
        {
            if (_latest is null)
            {
                SetOutput("Run an assessment first, then compare it with an earlier run.");
                return Task.CompletedTask;
            }

            var previous = _store.PreviousRun(_latest.AssessmentName, _latest.Id);
            SetOutput(previous is null ? "No earlier run of this assessment is saved." : comparisonRenderer.Render(new AssessmentComparison(previous, _latest, _assessment.Compare(previous, _latest))));
            return Task.CompletedTask;
        });
        foreach (var report in reports)
        {
            var format = report;
            AddButtonSameRow($"Export {format.FileExtension.TrimStart('.').ToUpperInvariant()}", _ => Export(reportPath.Text, format));
        }

        AddButtonSameRow("Saved assessments", _ =>
        {
            SetOutput(RenderSaved());
            return Task.CompletedTask;
        });
        AddButton("Load saved", _ =>
        {
            var saved = _store.List().FirstOrDefault(a => a.Name.Equals(name.Text.Trim(), StringComparison.OrdinalIgnoreCase));
            if (saved is null)
            {
                SetOutput($"No saved assessment named '{name.Text.Trim()}'. Press Saved assessments to see names.");
                return Task.CompletedTask;
            }

            targets.Text = string.Join(';', saved.Targets);
            ports.Text = string.Join(',', saved.Ports);
            approval.Text = string.Empty;
            SetOutput($"Loaded '{saved.Name}'. Review its scope, then type I AM AUTHORIZED before running.");
            return Task.CompletedTask;
        });
        Build();
        SetOutput("Enter exact hosts or full http(s) URLs separated by semicolons. No wildcard or network ranges.\n" +
                  "Checks: DNS, HTTPS certificate, website headers/cookies, and only the TCP ports you enter.\n" +
                  "Before running, type I AM AUTHORIZED in the Authorization field. Results are saved locally.");

        string RenderSaved() =>
            savedRenderer.Render([.. _store.List().Select(d => new SavedAssessment(d, _store.Runs(d.Name).Count))]);

        Task Export(string basePath, IReportRenderer<AssessmentRun> report)
        {
            if (_latest is null)
            {
                SetOutput("Run an assessment before exporting.");
                return Task.CompletedTask;
            }

            try
            {
                if (string.IsNullOrWhiteSpace(basePath))
                {
                    SetOutput("Enter a report file path.");
                    return Task.CompletedTask;
                }

                var path = Path.ChangeExtension(basePath.Trim(), report.FileExtension);
                Directory.CreateDirectory(Path.GetDirectoryName(Path.GetFullPath(path))!);
                File.WriteAllText(path, report.Render(_latest));
                SetOutput($"Saved report:\n{path}");
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or ArgumentException)
            {
                SetOutput($"Could not save report: {ex.Message}");
            }

            return Task.CompletedTask;
        }
    }

    /// <inheritdoc />
    public override string FeatureName => "Assessment";
}
