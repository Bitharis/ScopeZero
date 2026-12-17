namespace ScopeZero.App.Features.SystemMonitor;

/// <summary>Represents process resource usage at one sampling instant.</summary>
public sealed record ProcessRow(int Pid, string Name, long WorkingSetBytes, double CpuPercent, int Threads);

/// <summary>Contains a process and memory usage snapshot.</summary>
public sealed record SystemSnapshot(
    IReadOnlyList<ProcessRow> Processes, long TotalMemoryBytes, long AvailableMemoryBytes, int ProcessorCount);
