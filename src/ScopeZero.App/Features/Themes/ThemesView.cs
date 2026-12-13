using ScopeZero.App.Shell;

namespace ScopeZero.App.Features.Themes;

/// <summary>Allows the user to select an application color theme.</summary>
public sealed class ThemesView : FeatureView
{
    public ThemesView(AppearanceController appearance, Action<Action>? dispatch = null) : base(dispatch)
    {
        void ShowStatus() => SetOutput(
            $"Current theme: {DisplayName(appearance.Current)}\n\nChoose a theme. Your selection is saved."
            + (appearance.Warning is null ? string.Empty : $"\n\n{appearance.Warning}"));

        void Select(AppTheme theme)
        {
            appearance.Select(theme);
            ShowStatus();
        }

        AddQuickButton("Default (Cyan)", () => Select(AppTheme.Default), sameRow: false);
        AddQuickButton("Matrix", () => Select(AppTheme.Matrix));
        AddQuickButton("Red Team", () => Select(AppTheme.RedTeam));
        Build();
        ShowStatus();
    }

    /// <inheritdoc />
    public override string FeatureName => "Themes";

    private static string DisplayName(AppTheme theme) => theme == AppTheme.RedTeam ? "Red Team" : theme.ToString();
}
