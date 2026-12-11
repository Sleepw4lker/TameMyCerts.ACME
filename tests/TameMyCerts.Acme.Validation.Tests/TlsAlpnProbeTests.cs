using System.Net;
using System.Net.Security;
using System.Net.Sockets;
using System.Security.Authentication;
using System.Security.Cryptography.X509Certificates;
using TameMyCerts.Acme.Validation.Ports;

namespace TameMyCerts.Acme.Validation.Tests;

/// <summary>
/// The one adapter test: the real <see cref="TlsAlpnProbe"/> against a TLS listener on the
/// loopback interface, so that what the fast suite otherwise only exempts is proven to do what
/// the port promises — offer acme-tls/1, send the server name, bring back the certificate.
/// </summary>
public sealed class TlsAlpnProbeTests
{
    /// <summary>
    /// A budget like the one the adapter made for itself before it required one: the system clock,
    /// no attempt limit, ended by <paramref name="cancellationToken"/>.
    /// </summary>
    private static ValidationAttemptBudget Budget(CancellationToken cancellationToken) =>
        new(TimeProvider.System, Timeout.InfiniteTimeSpan, cancellationToken);

    private const string KeyAuthorization = "evaGxfADs6pSRb2LAv9IZf17Dt3juxGJ-PCt92wr-oA.nDNtTFB6VKzMzOSxRMlAe1Y5A7KCa0Cbqe8XAhcSGV0";

    private static X509Certificate2 PresentedCertificate() =>
        new ValidationCertificateBuilder().WithDnsName("www.example.test").WithKeyAuthorization(KeyAuthorization).Build();

    [Fact]
    public async Task Completes_a_handshake_offering_acme_tls_1_with_the_server_name_and_brings_back_the_certificate()
    {
        using X509Certificate2 certificate = PresentedCertificate();
        using var listener = LoopbackTlsListener.Start(certificate, ["acme-tls/1"]);

        TlsAlpnHandshake handshake = await new TlsAlpnProbe().HandshakeAsync(
            new TlsAlpnTarget("127.0.0.1", listener.Port, "www.example.test", [IPAddress.Loopback], Budget(TestContext.Current.CancellationToken)),
            TestContext.Current.CancellationToken);

        Assert.Equal("acme-tls/1", handshake.NegotiatedProtocol);
        Assert.True(handshake.TlsVersion >= SslProtocols.Tls12, $"negotiated {handshake.TlsVersion}");
        Assert.Equal(certificate.Export(X509ContentType.Cert), handshake.Certificate);
        Assert.Equal("www.example.test", await listener.ServerNameSeen);
    }

    [Fact]
    public async Task Reports_no_negotiated_protocol_when_the_host_ignores_ALPN()
    {
        // An ordinary HTTPS server that knows nothing of acme-tls/1 completes the handshake
        // without the extension (RFC 7301 §3.2). The validator refuses that; the adapter reports it.
        using X509Certificate2 certificate = PresentedCertificate();
        using var listener = LoopbackTlsListener.Start(certificate, null);

        TlsAlpnHandshake handshake = await new TlsAlpnProbe().HandshakeAsync(
            new TlsAlpnTarget("127.0.0.1", listener.Port, "www.example.test", [IPAddress.Loopback], Budget(TestContext.Current.CancellationToken)),
            TestContext.Current.CancellationToken);

        Assert.Null(handshake.NegotiatedProtocol);
        Assert.NotNull(handshake.Certificate);
    }

    [Fact]
    public async Task Surfaces_a_host_that_speaks_only_another_protocol_as_a_handshake_failure()
    {
        // RFC 7301 §3.2: a server that supports none of the offered protocols aborts with a fatal
        // no_application_protocol alert. Which exception the TLS stack reports it as is the
        // platform's business; the validator maps either to the tls problem type.
        using X509Certificate2 certificate = PresentedCertificate();
        using var listener = LoopbackTlsListener.Start(certificate, ["h2"]);

        Exception exception = await Assert.ThrowsAnyAsync<Exception>(() => new TlsAlpnProbe().HandshakeAsync(
            new TlsAlpnTarget("127.0.0.1", listener.Port, "www.example.test", [IPAddress.Loopback], Budget(TestContext.Current.CancellationToken)),
            TestContext.Current.CancellationToken));

        Assert.True(exception is AuthenticationException or IOException, exception.GetType().FullName);
    }

    [Fact]
    public async Task Falls_back_to_the_IPv4_address_when_the_IPv6_address_does_not_connect()
    {
        // The listener is IPv4 only, so the IPv6 loopback address (or, on a host without IPv6,
        // the attempt to use it) fails and the first IPv4 address is the one that answers.
        using X509Certificate2 certificate = PresentedCertificate();
        using var listener = LoopbackTlsListener.Start(certificate, ["acme-tls/1"]);

        TlsAlpnHandshake handshake = await new TlsAlpnProbe().HandshakeAsync(
            new TlsAlpnTarget("127.0.0.1", listener.Port, "www.example.test", [IPAddress.IPv6Loopback, IPAddress.Loopback], Budget(TestContext.Current.CancellationToken)),
            TestContext.Current.CancellationToken);

        Assert.Equal("acme-tls/1", handshake.NegotiatedProtocol);
    }

    [Fact]
    public async Task Surfaces_a_closed_port_as_a_socket_failure()
    {
        int closedPort;

        using (X509Certificate2 certificate = PresentedCertificate())
        using (var listener = LoopbackTlsListener.Start(certificate, ["acme-tls/1"]))
        {
            closedPort = listener.Port;
        }

        await Assert.ThrowsAnyAsync<SocketException>(() => new TlsAlpnProbe().HandshakeAsync(
            new TlsAlpnTarget("127.0.0.1", closedPort, "www.example.test", [IPAddress.Loopback], Budget(TestContext.Current.CancellationToken)),
            TestContext.Current.CancellationToken));
    }

    [Theory]
    [InlineData(1000)]
    [InlineData(0)]
    public async Task Surfaces_cancellation_during_a_stalled_handshake_as_cancellation_and_not_as_an_IO_failure(int budgetMilliseconds)
    {
        // The validator's thirty-second budget cancels the token; the host accepted the connection and
        // then said nothing. The validator maps cancellation to connection and an IOException to
        // tls, so which one the TLS stack throws here decides what the server owner is told. On a
        // loaded runner the budget may even run out during the connect, which Windows reports as
        // an aborted socket operation; the adapter owes the caller cancellation in that case too.
        // A budget of nothing is the most loaded runner of all: it runs out before the connect has
        // begun, so no connection ever reaches the listener (#1548).
        using TcpListener silent = new(IPAddress.Loopback, 0);
        silent.Start();
        using CancellationTokenSource budget = new(TimeSpan.FromMilliseconds(budgetMilliseconds));
        Task<TcpClient> accepted = silent.AcceptTcpClientAsync(TestContext.Current.CancellationToken).AsTask();

        Task<TlsAlpnHandshake> handshake = new TlsAlpnProbe().HandshakeAsync(
            new TlsAlpnTarget("127.0.0.1", ((IPEndPoint)silent.LocalEndpoint).Port, "www.example.test", [IPAddress.Loopback], Budget(budget.Token)),
            budget.Token);

        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => handshake);

        // Lets go of the connection, if one was made. When the budget ran out before the connect
        // began, none ever arrives, and waiting for it would wait for ever (#1548): stopping the
        // listener ends the accept either way.
        silent.Stop();

        try
        {
            using TcpClient held = await accepted;
        }
        catch (Exception exception) when (exception is SocketException or ObjectDisposedException)
        {
            // No connection was made: the accept was ended by stopping the listener.
        }
    }

    /// <summary>A TLS server on the loopback interface that serves one handshake and records the server name it was asked for.</summary>
    private sealed class LoopbackTlsListener : IDisposable
    {
        private readonly TcpListener _listener;
        private readonly CancellationTokenSource _stopping = new();
        private readonly TaskCompletionSource<string?> _serverName = new(TaskCreationOptions.RunContinuationsAsynchronously);

        private LoopbackTlsListener(TcpListener listener) => _listener = listener;

        public int Port => ((IPEndPoint)_listener.LocalEndpoint).Port;

        public Task<string?> ServerNameSeen => _serverName.Task;

        public static LoopbackTlsListener Start(X509Certificate2 certificate, List<string>? protocols)
        {
            TcpListener listener = new(IPAddress.Loopback, 0);
            listener.Start();
            LoopbackTlsListener loopback = new(listener);
            _ = loopback.ServeOneAsync(certificate, protocols);

            return loopback;
        }

        public void Dispose()
        {
            _stopping.Cancel();
            _listener.Stop();
            _stopping.Dispose();
        }

        private async Task ServeOneAsync(X509Certificate2 certificate, List<string>? protocols)
        {
            try
            {
                using TcpClient client = await _listener.AcceptTcpClientAsync(_stopping.Token);
                await using SslStream tls = new(client.GetStream());
                await tls.AuthenticateAsServerAsync(
                    new SslServerAuthenticationOptions
                    {
                        ServerCertificateSelectionCallback = (_, serverName) =>
                        {
                            _serverName.TrySetResult(serverName);

                            return certificate;
                        },
                        ApplicationProtocols = protocols?.Select(protocol => new SslApplicationProtocol(protocol)).ToList(),
                        ClientCertificateRequired = false,
                    },
                    _stopping.Token);

                // acme-tls/1 carries no data: the client closes once the handshake is complete.
                await tls.ReadExactlyAsync(new byte[1], _stopping.Token);
            }
            catch (Exception)
            {
                // A refused protocol, a client that closed, or the listener being stopped: each is
                // the end of this one handshake, and the test asserts on the client's side.
                _serverName.TrySetResult(null);
            }
        }
    }
}
