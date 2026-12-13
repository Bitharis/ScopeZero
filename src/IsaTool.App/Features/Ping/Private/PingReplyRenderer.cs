using IsaTool.App.Shell;

namespace IsaTool.App.Features.Ping;

internal sealed class PingReplyRenderer : IResultRenderer<PingReply>
{
    public string Render(PingReply r) => $"#{r.Sequence} {r.Address} {r.Status} {r.RoundTripMs} ms\n";
}
