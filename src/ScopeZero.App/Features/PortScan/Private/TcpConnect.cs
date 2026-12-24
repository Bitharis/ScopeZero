using System.Diagnostics;
using System.Net;
using System.Net.Sockets;

namespace ScopeZero.App.Features.PortScan;

/// <summary>Makes single TCP connect attempts and classifies the reply.</summary>
internal static class TcpConnect
{
    // SIO_TCP_INITIAL_RTO with TCP_INITIAL_RTO_PARAMETERS { Rtt = unspecified, MaxSynRetransmissions = none }.
    private const int SioTcpInitialRto = unchecked((int)0x98000011);
    private const SocketOptionName TcpFailConnectOnIcmpError = (SocketOptionName)18;
    private static readonly byte[] NoSynRetransmissions = [0xFF, 0xFF, 0xFE, 0x00];

    /// <summary>
    /// Attempts one connection. Returns the port state, or <see langword="null"/> when nothing answered within
    /// <paramref name="timeout"/> so the caller can decide whether to retry.
    /// </summary>
    public static async Task<(PortState? State, TimeSpan Elapsed)> AttemptAsync(
        IPAddress address,
        int port,
        TimeSpan timeout,
        CancellationToken ct)
    {
        var sw = Stopwatch.StartNew();
        using var limit = CancellationTokenSource.CreateLinkedTokenSource(ct);
        try
        {
            using var socket = CreateSocket(address.AddressFamily);
            
            limit.CancelAfter(timeout);
            await socket.ConnectAsync(new IPEndPoint(address, port), limit.Token).ConfigureAwait(false);
            return (PortState.Open, sw.Elapsed);
        }
        catch (OperationCanceledException) when (!ct.IsCancellationRequested)
        {
            return (null, sw.Elapsed);
        }
        catch (SocketException ex)
        {
            PortState? state = ex.SocketErrorCode switch
            {
                SocketError.ConnectionRefused => PortState.Closed,
                SocketError.HostUnreachable or
                SocketError.NetworkUnreachable or
                SocketError.HostDown or
                SocketError.AccessDenied => PortState.Filtered,
                SocketError.TooManyOpenSockets or
                SocketError.NoBufferSpaceAvailable or SocketError.AddressAlreadyInUse => PortState.ResourceExhaustion,
                _ => null,
            };
            return (state, sw.Elapsed);
        }
    }

    /// <summary>Resolves a host name or IP literal to the address to scan.</summary>
    public static async Task<IPAddress> ResolveAsync(string host, CancellationToken ct)
    {
        if (IPAddress.TryParse(host, out var literal))
        {
            return literal;
        }

        var addresses = await System.Net.Dns.GetHostAddressesAsync(host, ct).ConfigureAwait(false);
        return addresses.FirstOrDefault(a => a.AddressFamily == AddressFamily.InterNetwork)
            ?? addresses.FirstOrDefault()
            ?? throw new SocketException((int)SocketError.HostNotFound);
    }

    private static Socket CreateSocket(AddressFamily family)
    {
        // A zero linger timeout closes with RST: no FIN exchange and no TIME_WAIT entry per probed port.
        var socket = new Socket(family, SocketType.Stream, ProtocolType.Tcp) { LingerState = new LingerOption(true, 0) };
        if (OperatingSystem.IsWindows())
        {
            // Windows otherwise retries SYNs after a RST (about 2 s per closed port) and ignores ICMP
            // unreachable replies during connect. Retries are handled by the scanner instead.
            TrySet(() => socket.IOControl(SioTcpInitialRto, NoSynRetransmissions, null));
            TrySet(() => socket.SetSocketOption(SocketOptionLevel.Tcp, TcpFailConnectOnIcmpError, true));
        }

        return socket;
    }

    private static void TrySet(Action apply)
    {
        try
        {
            apply();
        }
        catch (SocketException)
        {
            // Not supported by this Windows version; the default behaviour is still correct, only slower.
        }
    }
}
