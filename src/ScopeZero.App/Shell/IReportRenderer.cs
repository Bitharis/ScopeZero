namespace ScopeZero.App.Shell;

/// <summary>Renders a result model into a file format suitable for export.</summary>
public interface IReportRenderer<in T>
{
    /// <summary>Gets the file extension, including the leading dot, for the rendered format.</summary>
    string FileExtension { get; }

    string Render(T result);
}
