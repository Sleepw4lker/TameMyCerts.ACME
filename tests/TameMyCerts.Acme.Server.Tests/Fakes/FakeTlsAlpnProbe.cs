using System.Net.Sockets;
using TameMyCerts.Acme.Validation.Ports;

namespace TameMyCerts.Acme.Server.Tests.Fakes;

/// <summary>
/// Stands in for the TLS handshake with a server owner's host: yields what a test said the host
/// presents, and remembers every handshake it was asked for. A host nothing was published for
/// refuses the connection, as a host with nothing listening does.
/// </summary>
public sealed class FakeTlsAlpnProbe : ITlsAlpnProbe
{
    private readonly List<TlsAlpnTarget> _requests = [];

    /// <summary>
    /// The text of the exception a refused connection throws: what no client may read (ADR 0086).
    /// The operating system words it, in its own language.
    /// </summary>
    public static IReadOnlyList<string> TextsNotToDisclose { get; } = [Refused().Message];

    /// <summary>What a handshake with a host yields, by the host connected to.</summary>
    public IDictionary<string, TlsAlpnHandshake> Handshakes { get; } = new Dictionary<string, TlsAlpnHandshake>(StringComparer.Ordinal);

    public IReadOnlyList<TlsAlpnTarget> Requests
    {
        get
        {
            lock (_requests)
            {
                return [.. _requests];
            }
        }
    }

    public Task<TlsAlpnHandshake> HandshakeAsync(TlsAlpnTarget target, CancellationToken cancellationToken)
    {
        lock (_requests)
        {
            _requests.Add(target);
        }

        return Handshakes.TryGetValue(target.Host, out TlsAlpnHandshake? handshake)
            ? Task.FromResult(handshake)
            : Task.FromException<TlsAlpnHandshake>(Refused());
    }

    private static SocketException Refused() => new((int)SocketError.ConnectionRefused);
}
