namespace ScopeZero.App.Features.Proxy;

/// <summary>Passively analyzes captured flows for security issues without sending any traffic.</summary>
public interface IFlowScanner
{
    /// <summary>Runs every registered <see cref="IFlowCheck"/> against the given flows.</summary>
    /// <exception cref="OperationCanceledException">The scan was cancelled.</exception>
    IReadOnlyList<FlowIssue> Scan(IEnumerable<CapturedFlow> flows, CancellationToken ct = default);
}
