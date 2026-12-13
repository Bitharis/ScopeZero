using System.Text;
using IsaTool.App.Shell;

namespace IsaTool.App.Features.LogViewer;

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
