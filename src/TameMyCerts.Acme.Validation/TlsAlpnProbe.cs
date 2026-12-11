using System.Diagnostics.CodeAnalysis;
using System.Net;
using System.Net.Security;
using System.Net.Sockets;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using TameMyCerts.Acme.Validation.Ports;

namespace TameMyCerts.Acme.Validation;

/// <summary>
/// Performs one TLS handshake with a server owner's host and reports what it yielded. What is
/// offered is <see cref="TlsAlpnPolicy"/>; what it means is decided above this adapter.
/// </summary>
[ExcludeFromCodeCoverage(Justification = "Adapter: contains no logic, and is excluded by ADR 0010.")]
public sealed class TlsAlpnProbe : ITlsAlpnProbe
{
    /// <inheritdoc/>
    public async Task<TlsAlpnHandshake> HandshakeAsync(TlsAlpnTarget target, CancellationToken cancellationToken)
    {
        // Which address, and in what order, was decided above this adapter (AddressFallback), which
        // also turns a connect cut short by the attempt's cancellation into cancellation, as the
        // port promises, and not into the aborted I/O operation Windows reports. Each connection's
        // limit runs on the attempt's budget.
        using Socket socket = await AddressFallback
            .ConnectAsync(
                target.Addresses,
                (address, token) => ConnectToAsync(address, target.Port, token),
                target.Budget,
                target.Report)
            .ConfigureAwait(false);

        await using NetworkStream network = new(socket, ownsSocket: false);
        await using SslStream tls = new(network, leaveInnerStreamOpen: false);
        await tls.AuthenticateAsClientAsync(TlsAlpnPolicy.CreateClientOptions(target.ServerName), cancellationToken).ConfigureAwait(false);

        string? negotiated = tls.NegotiatedApplicationProtocol.Protocol.IsEmpty
            ? null
            : Encoding.ASCII.GetString(tls.NegotiatedApplicationProtocol.Protocol.Span);
        byte[]? certificate = tls.RemoteCertificate?.Export(X509ContentType.Cert);

        return new TlsAlpnHandshake(negotiated, tls.SslProtocol, certificate);
    }

    private static async Task<Socket> ConnectToAsync(IPAddress address, int port, CancellationToken cancellationToken)
    {
        Socket socket = new(address.AddressFamily, SocketType.Stream, ProtocolType.Tcp);

        try
        {
            await socket.ConnectAsync(address, port, cancellationToken).ConfigureAwait(false);

            return socket;
        }
        catch
        {
            socket.Dispose();

            throw;
        }
    }
}
