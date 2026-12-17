using System.Text;
using ScopeZero.App.Shell;

namespace ScopeZero.App.Features.SystemMonitor;

/// <summary>Renders the snapshot's processes in the order given, limited to the first 60.</summary>
internal sealed class SystemSnapshotRenderer : IResultRenderer<SystemSnapshot>
{
    private const int MaxRows = 60;

    public string Render(SystemSnapshot s)
    {
        var sb = new StringBuilder();
        sb.AppendLine($"CPUs: {s.ProcessorCount}   Memory: {s.TotalMemoryBytes / 1048576} MB total, ~{s.AvailableMemoryBytes / 1048576} MB free");
        sb.AppendLine($"{"PID",7} {"CPU%",6} {"MEM MB",8} {"THR",4}  NAME");
        foreach (var p in s.Processes.Take(MaxRows))
        {
            sb.AppendLine($"{p.Pid,7} {p.CpuPercent,6:F1} {p.WorkingSetBytes / 1048576,8} {p.Threads,4}  {p.Name}");
        }

        return sb.ToString();
    }
}
