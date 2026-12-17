using ScopeZero.App.Shell;

namespace ScopeZero.App.Features.Http;

/// <summary>Provides the interactive interface for sending HTTP requests.</summary>
public sealed class HttpView : FeatureView
{
    public HttpView(IHttpProbeService probeService, IResultRenderer<HttpProbeResult> renderer, Action<Action>? dispatch = null) : base(dispatch)
    {
        var url = AddField("URL", "https://");
        var method = AddField("Method", "GET");
        var headers = AddField("Headers", "Accept: */*");
        var body = AddField("Body");
        AddButton("Send", async ct =>
        {
            SetOutput("Sending...");
            var request = new HttpProbeRequest(
                url.Text,
                method.Text.Trim(),
                probeService.ParseHeaders(headers.Text),
                body.Text);
            SetOutput(renderer.Render(await probeService.SendAsync(request, ct)));
        });
        AddButtonSameRow("Send (ignore TLS errors)", async ct =>
        {
            SetOutput("Sending...");
            var request = new HttpProbeRequest(url.Text, method.Text.Trim(),
                probeService.ParseHeaders(headers.Text), body.Text, IgnoreCertificateErrors: true);
            var result = await probeService.SendAsync(request, ct);
            SetOutput(renderer.Render(result));
        });
        Build();
    }

    /// <inheritdoc />
    public override string FeatureName => "HTTP client";
}
