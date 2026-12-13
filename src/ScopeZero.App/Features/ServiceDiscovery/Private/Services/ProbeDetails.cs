namespace ScopeZero.App.Features.ServiceDiscovery;

internal static class ProbeDetails
{
    /// <summary>Adds a "label: value" line with control and format characters removed and the length capped.</summary>
    internal static void Add(List<string> details, string label, string value)
    {
        var sanitized = new string(value.Where(c => !char.IsControl(c) && char.GetUnicodeCategory(c) != System.Globalization.UnicodeCategory.Format)
            .Take(512).ToArray());
        if (sanitized.Length > 0) details.Add($"{label}: {sanitized}");
    }
}
