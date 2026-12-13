using ScopeZero.App.Shell;

namespace ScopeZero.App.Features.LogViewer;

/// <summary>Provides the interactive interface for viewing and following log files.</summary>
public sealed class LogViewerView : FeatureView
{
    public LogViewerView(ILogReader logReader, IResultRenderer<IEnumerable<string>> renderer, Action<Action>? dispatch = null) : base(dispatch)
    {
        var path = AddField("File");
        var filter = AddField("Filter");
        var regex = AddField("Regex (y/n)", "n");
        AddButton("Show tail", async ct =>
        {
            var f = MakeFilter(filter.Text, regex.Text);
            var (lines, _) = await logReader.ReadTailAsync(path.Text.Trim(), 2000, ct);
            SetOutput(renderer.Render(lines.Where(f.Matches)));
        });
        AddButtonSameRow("Follow", async ct =>
        {
            var file = path.Text.Trim();
            var f = MakeFilter(filter.Text, regex.Text);
            var (lines, offset) = await logReader.ReadTailAsync(file, 500, ct);
            SetOutput(renderer.Render(lines.Where(f.Matches)));
            using var timer = new PeriodicTimer(TimeSpan.FromMilliseconds(500));
            while (await timer.WaitForNextTickAsync(ct))
            {
                (lines, offset) = await logReader.ReadAppendedAsync(file, offset, ct);
                var matched = lines.Where(f.Matches).ToList();
                if (matched.Count > 0)
                {
                    AppendOutput(renderer.Render(matched));
                }
            }
        });
        AddStopButton();
        Build();
    }

    /// <inheritdoc />
    public override string FeatureName => "Log viewer";

    private static LogFilter MakeFilter(string pattern, string regex) =>
        new(pattern, regex.Trim().StartsWith('y'));
}
