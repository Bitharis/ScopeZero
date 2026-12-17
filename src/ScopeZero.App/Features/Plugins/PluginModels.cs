using ScopeZero.Plugins;

namespace ScopeZero.App.Features.Plugins;

/// <summary>Describes a plugin's approval and load state.</summary>
public enum PluginStatus
{
    NotAllowed,
    HashMismatch,
    Disabled,
    Loaded,
    Failed,
}

/// <summary>Tracks an instantiated plugin and its runtime health.</summary>
public sealed class PluginInstance(IPlugin plugin)
{
    public IPlugin Plugin { get; } = plugin;

    public bool Disabled { get; set; }

    public int Errors { get; set; }

    public string? LastError { get; set; }

    public string Capabilities =>
        string.Join(", ", new[]
        {
            Plugin is IRequestHook ? "request hook" : null,
            Plugin is IResponseHook ? "response hook" : null,
            Plugin is IBodyDecoder ? "body decoder" : null,
        }.Where(c => c is not null));
}

/// <summary>Describes a discovered plugin folder and its loaded instances.</summary>
public sealed class PluginInfo(string folder, string path)
{
    public string Folder { get; } = folder;

    public string Path { get; } = path;

    public string Sha256 { get; set; } = string.Empty;

    /// <summary>Hash of the files that were actually loaded into this process.</summary>
    public string? LoadedSha256 { get; set; }

    public string? ApprovedSha256 { get; set; }

    public bool Enabled { get; set; }

    public PluginStatus Status { get; set; } = PluginStatus.NotAllowed;

    public string? Error { get; set; }

    public List<PluginInstance> Instances { get; } = [];
}

/// <summary>Represents a persisted approval decision for a plugin folder.</summary>
public sealed class AllowedPlugin
{
    public string Folder { get; set; } = string.Empty;

    public string Sha256 { get; set; } = string.Empty;

    public bool Enabled { get; set; } = true;
}

/// <summary>Contains persisted approved plugin entries.</summary>
public sealed class AllowList
{
    public List<AllowedPlugin> Plugins { get; set; } = [];
}
