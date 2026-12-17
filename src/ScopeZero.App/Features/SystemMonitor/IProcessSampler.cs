namespace ScopeZero.App.Features.SystemMonitor;

/// <summary>Samples processes and computes CPU utilization between samples.</summary>
public interface IProcessSampler
{
    /// <summary>Collects the current process and managed-memory snapshot.</summary>
    SystemSnapshot Sample();
}
