using ScopeZero.App.Shell;

namespace ScopeZero.App.Features.ServiceDiscovery;

internal sealed class ServiceResultRenderer : IResultRenderer<ServiceResult>
{
    public string Render(ServiceResult result)
    {
        var details = result.Details is { Count: > 0 }
            ? string.Concat(result.Details.Select(detail => $"          {detail}\n"))
            : string.Empty;
        return $"{result.Port,5}/{result.Transport} {result.Description}\n{details}";
    }
}
