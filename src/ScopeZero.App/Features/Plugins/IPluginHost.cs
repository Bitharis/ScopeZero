using ScopeZero.Plugins;

namespace ScopeZero.App.Features.Plugins;

/// <summary>Manages plugins and applies their hooks and decoders.</summary>
public interface IPluginHost
{
    string Directory { get; }

    IReadOnlyList<PluginInfo> Plugins { get; }

    void Reload();

    void Allow(string folder);

    void SetEnabled(string folder, bool enabled);

    RequestOutcome ApplyRequest(MutableRequest request, List<string> applied);

    void ApplyResponse(MutableRequest request, MutableResponse response, List<string> applied);

    string? TryDecode(DecoderInput input);
}
