namespace ScopeZero.App.Features.Proxy;

/// <summary>Masks secret values so they can be shown as evidence without disclosing them.</summary>
internal static class SecretMask
{
    private const int VisiblePrefix = 4;

    internal static string Mask(string secret) =>
        secret.Length <= VisiblePrefix * 2
            ? $"*** ({secret.Length} chars)"
            : $"{secret[..VisiblePrefix]}*** ({secret.Length} chars)";
}
