using System.Net;
using ScopeZero.App.Shell;

namespace ScopeZero.App.Features.Assessment;

internal sealed class AssessmentHtmlReport : IReportRenderer<AssessmentRun>
{
    public string FileExtension => ".html";

    public string Render(AssessmentRun run)
    {
        static string E(string? value) => WebUtility.HtmlEncode(value ?? "");
        var rows = string.Join(Environment.NewLine, run.Findings.Select(f =>
            $"<tr><td>{E(f.Severity)}</td><td>{E(f.Target)}</td><td>{E(f.Summary)}</td><td><pre>{E(f.Evidence)}</pre></td></tr>"));
        return $$"""
            <!doctype html>
            <html lang="en"><meta charset="utf-8"><meta name="viewport" content="width=device-width">
            <title>ScopeZero assessment: {{E(run.AssessmentName)}}</title>
            <style>body{font:15px system-ui,sans-serif;margin:2rem;color:#18212b}table{border-collapse:collapse;width:100%}th,td{border:1px solid #ccd3d9;padding:.55rem;text-align:left;vertical-align:top}th{background:#eef2f5}pre{white-space:pre-wrap;margin:0}.meta{color:#52606b}</style>
            <h1>{{E(run.AssessmentName)}}</h1>
            <p class="meta">{{E(run.StartedAt.LocalDateTime.ToString("f"))}} · Scope: {{E(string.Join("; ", run.Scope))}}</p>
            <p>Informational checks only; review findings in context before treating them as defects.</p>
            <table><thead><tr><th>Level</th><th>Target</th><th>Finding</th><th>Evidence</th></tr></thead><tbody>{{rows}}</tbody></table>
            </html>
            """;
    }
}
