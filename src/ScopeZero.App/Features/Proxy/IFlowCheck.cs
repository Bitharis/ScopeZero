using ScopeZero.Core.Security;

namespace ScopeZero.App.Features.Proxy;

/// <summary>One passive rule applied to a captured flow. Register additional implementations to extend the scanner.</summary>
public interface IFlowCheck
{
    /// <summary>Returns the issues this rule finds in the flow. Evidence must mask any secret values.</summary>
    IEnumerable<SecurityFinding> Inspect(FlowScanContext context);
}
