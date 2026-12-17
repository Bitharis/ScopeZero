using ScopeZero.Core.Security;

namespace ScopeZero.App.Features.Proxy;

/// <summary>A security finding attributed to one captured flow.</summary>
public sealed record FlowIssue(int FlowId, string Method, string Url, SecurityFinding Finding);
