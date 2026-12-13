namespace ScopeZero.App.Shell;

/// <summary>Turns a result model into the text shown in a feature's output pane.</summary>
public interface IResultRenderer<in T>
{
    string Render(T result);
}
