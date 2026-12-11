using System.Diagnostics.CodeAnalysis;
using System.Net;
using System.Net.Security;
using System.Net.Sockets;
using System.Security.Cryptography.X509Certificates;

namespace TameMyCerts.Acme.Server.Health;

/// <summary>
/// Reads the certificate this host's HTTPS binding presents by making the TLS handshake a client
/// makes, over the loopback interface, with the host name of <c>Acme:BaseUrl</c> as Server Name
/// Indication. That is the binding the installer makes, a host header with SNI, so what is read is
/// exactly what a client is shown by this host, never by a load balancer in front of it.
/// </summary>
/// <remarks>
/// The certificate is accepted whatever it is: the handshake is made to read it, not to trust it.
/// Nothing is sent over the connection, which is closed once the handshake is done.
/// </remarks>
[ExcludeFromCodeCoverage(Justification = "Adapter: makes a TLS handshake and contains no logic, and is excluded by ADR 0010.")]
public sealed class LoopbackHttpsCertificateReader : IHttpsCertificateReader
{
    /// <summary>How long the connection and the handshake may take together.</summary>
    private static readonly TimeSpan s_deadline = TimeSpan.FromSeconds(10);

    /// <inheritdoc/>
    [SuppressMessage(
        "Security",
        "CA5359:Do Not Disable Certificate Validation",
        Justification = "Deliberate: the handshake is made to read the certificate this host presents, expired or not, " +
            "and nothing is sent over the connection.")]
    public async Task<HttpsCertificate> ReadAsync(Uri baseUrl, CancellationToken cancellationToken)
    {
        using var deadline = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        deadline.CancelAfter(s_deadline);

        using TcpClient client = new(AddressFamily.InterNetwork);
        X509Certificate2? presented = null;

        try
        {
            await client.ConnectAsync(IPAddress.Loopback, baseUrl.Port, deadline.Token).ConfigureAwait(false);

            await using SslStream stream = new(client.GetStream(), leaveInnerStreamOpen: false);
            await stream.AuthenticateAsClientAsync(
                new SslClientAuthenticationOptions
                {
                    TargetHost = baseUrl.IdnHost,
                    RemoteCertificateValidationCallback = (_, certificate, _, _) =>
                    {
                        presented = certificate is null ? null : new X509Certificate2(certificate);

                        return true;
                    },
                },
                deadline.Token).ConfigureAwait(false);
        }
        catch (Exception exception) when (exception is SocketException or OperationCanceledException or System.Security.Authentication.AuthenticationException
            && !cancellationToken.IsCancellationRequested)
        {
            throw new IOException(
                $"The HTTPS binding of this host on port {baseUrl.Port} for {baseUrl.IdnHost} could not be read: {exception.Message}",
                exception);
        }

        using X509Certificate2 certificate = presented
            ?? throw new IOException($"The HTTPS binding of this host on port {baseUrl.Port} for {baseUrl.IdnHost} presented no certificate.");

        return new HttpsCertificate(certificate.Thumbprint, certificate.NotAfter.ToUniversalTime());
    }
}
