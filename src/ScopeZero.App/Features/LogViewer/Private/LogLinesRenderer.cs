using System.Text;
using ScopeZero.App.Shell;

namespace ScopeZero.App.Features.LogViewer;

internal sealed class LogLinesRenderer : IResultRenderer<IEnumerable<string>>
{
    public string Render(IEnumerable<string> lines)
    {
        var sb = new StringBuilder();
        foreach (var l in lines)
        {
            sb.AppendLine(l);
        }

        return sb.ToString();
    }
}
