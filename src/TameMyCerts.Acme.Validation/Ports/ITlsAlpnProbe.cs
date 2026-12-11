using System.Net.Sockets;
using System.Security.Authentication;

namespace TameMyCerts.Acme.Validation.Ports;

/// <summary>
/// The port onto an outbound TLS handshake, used by <c>tls-alpn-01</c> Validation to obtain the
/// Validation Certificate a server owner's host presents.
/// </summary>
/// <remarks>
/// One handshake and nothing after it: <c>acme-tls/1</c> carries no application data (RFC 8737
/// §4). What is offered in the handshake — the protocol name, the server name, which TLS versions
/// — is <see cref="TlsAlpnPolicy"/>, so that this port stays a plain handshake. Whether what came
/// back proves anything is Validation's decision, above this port.
/// </remarks>
public interface ITlsAlpnProbe
{
    /// <summary>
    /// Connects to the target and completes a TLS handshake offering only <c>acme-tls/1</c>, with
    /// the target's server name as the server name indication.
    /// </summary>
    /// <param name="target">Where to connect, and the server name to send.</param>
    /// <param name="cancellationToken">Cancels the connection or the handshake.</param>
    /// <returns>What the handshake yielded.</returns>
    /// <exception cref="SocketException">No connection could be made: refused, unreachable, or the name does not resolve.</exception>
    /// <exception cref="AuthenticationException">The handshake failed, for example because the host refused every offered protocol.</exception>
    /// <exception cref="IOException">The connection was dropped during the handshake.</exception>
    /// <exception cref="OperationCanceledException">The token was cancelled before the handshake completed, whether during the connection or the handshake itself.</exception>
    Task<TlsAlpnHandshake> HandshakeAsync(TlsAlpnTarget target, CancellationToken cancellationToken);
}
