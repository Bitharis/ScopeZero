namespace ScopeZero.App.Features.ServiceDiscovery;

internal static class RedisWire
{
    internal const string Ping = "*1\r\n$4\r\nPING\r\n";

    internal static bool IsResponse(string? response) =>
        response == "+PONG" || response?.StartsWith("-NOAUTH ", StringComparison.Ordinal) == true;
}
