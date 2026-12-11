using System.Net;
using System.Net.Sockets;
using System.Text;
using TameMyCerts.Acme.Domain.Orders;
using TameMyCerts.Acme.Validation.Ports;

namespace TameMyCerts.Acme.Validation.Tests;

/// <summary>
/// The real <see cref="OutboundHttpProbe"/>, with the production handler: what it throws for a body
/// the transport cannot read, which <see cref="Http01ChallengeValidator"/> catches, and for a host
/// the HTTP stack cannot name, which the validator refuses before it fetches.
/// </summary>
public sealed class OutboundHttpProbeTests
{
    /// <summary>
    /// A budget like the one the adapter made for itself before it required one: the system clock,
    /// no attempt limit, ended by <paramref name="cancellationToken"/>.
    /// </summary>
    private static ValidationAttemptBudget Budget(CancellationToken cancellationToken) =>
        new(TimeProvider.System, Timeout.InfiniteTimeSpan, cancellationToken);

    /// <summary>
    /// How long the responder may still take once the client is done with it: long enough for a
    /// loaded runner, and a bound, because a client that never connected leaves the responder
    /// waiting for a connection for ever (#1548).
    /// </summary>
    private static readonly TimeSpan s_servingWait = TimeSpan.FromSeconds(10);

    [Theory]
    [InlineData("HTTP/1.1 200 OK\r\nContent-Length: 100\r\n\r\nshort")]
    [InlineData("HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\nzz\r\nabc")]
    public async Task Throws_an_IOException_for_a_body_that_breaks_off_or_cannot_be_read(string response)
    {
        using TcpListener listener = new(IPAddress.Loopback, 0);
        listener.Start();
        int port = ((IPEndPoint)listener.LocalEndpoint).Port;
        Task serving = AnswerOnceAsync(listener, response, TestContext.Current.CancellationToken);
        using HttpClient client = new(OutboundHttpPolicy.CreateHandler());
        OutboundHttpProbe probe = new(client);

        await Assert.ThrowsAnyAsync<IOException>(() => probe.FetchAsync(
            new OutboundHttpTarget(new Uri($"http://127.0.0.1:{port}/"), [IPAddress.Loopback], Budget(TestContext.Current.CancellationToken)),
            TestContext.Current.CancellationToken));
        await serving.WaitAsync(s_servingWait, TestContext.Current.CancellationToken);
    }

    [Fact]
    public async Task Throws_a_UriFormatException_for_a_host_name_with_no_ASCII_form_before_connecting()
    {
        // Why Http01ChallengeValidator checks a redirect's host before it fetches: this is not an
        // exception it could treat as a failed connection.
        using HttpClient client = new(OutboundHttpPolicy.CreateHandler());
        OutboundHttpProbe probe = new(client);

        await Assert.ThrowsAsync<UriFormatException>(() => probe.FetchAsync(
            new OutboundHttpTarget(new Uri("http://­.example.test/"), [IPAddress.Loopback], Budget(TestContext.Current.CancellationToken)),
            TestContext.Current.CancellationToken));
    }

    [Fact]
    public async Task Ends_a_response_whose_headers_exceed_the_limit_as_a_connection_problem_of_the_validator()
    {
        // The headers are read up to the handler's limit and no further; what the transport throws
        // then is a failed fetch the validator reports in fixed words, not an error of its own.
        using TcpListener listener = new(IPAddress.Loopback, 0);
        listener.Start();
        int port = ((IPEndPoint)listener.LocalEndpoint).Port;
        string response = "HTTP/1.1 200 OK\r\nX-Filler: " + new string('a', 80 * 1024) + "\r\nContent-Length: 0\r\n\r\n";
        Task serving = AnswerOnceIgnoringAResetAsync(listener, response, TestContext.Current.CancellationToken);
        using HttpClient client = new(OutboundHttpPolicy.CreateHandler());
        Http01ChallengeValidator validator = new(
            new LoopbackProbe(new OutboundHttpProbe(client), port),
            new StubAddressResolver(),
            ValidationTargets.Policy(),
            TimeProvider.System);

        ChallengeValidationOutcome outcome = await validator.ValidateAsync(
            new ChallengeValidationRequest(new Identifier(IdentifierType.Dns, "www.example.test"), "token", "token.thumbprint"),
            TestContext.Current.CancellationToken);
        await serving.WaitAsync(s_servingWait, TestContext.Current.CancellationToken);

        Assert.Equal(
            new ChallengeError(
                "urn:ietf:params:acme:error:connection",
                "Fetching http://www.example.test/.well-known/acme-challenge/token failed: the request failed."),
            outcome.Error);
        Assert.Equal(
            HttpRequestError.ConfigurationLimitExceeded,
            Assert.IsType<HttpRequestException>(outcome.Cause).HttpRequestError);
    }

    private static async Task AnswerOnceIgnoringAResetAsync(TcpListener listener, string response, CancellationToken cancellationToken)
    {
        try
        {
            await AnswerOnceAsync(listener, response, cancellationToken);
        }
        catch (Exception exception) when (exception is IOException or SocketException)
        {
            // The client stopped reading at its limit and reset the connection.
        }
    }

    /// <summary>Sends each fetch to the loopback responder's port, whatever URL and addresses the validator chose.</summary>
    private sealed class LoopbackProbe(IOutboundHttpProbe inner, int port) : IOutboundHttpProbe
    {
        public Task<OutboundHttpResponse> FetchAsync(OutboundHttpTarget target, CancellationToken cancellationToken) =>
            inner.FetchAsync(
                new OutboundHttpTarget(new UriBuilder(target.Url) { Host = "127.0.0.1", Port = port }.Uri, [IPAddress.Loopback], Budget(cancellationToken)),
                cancellationToken);
    }

    [Fact]
    public async Task Sends_the_User_Agent_and_Accept_on_the_first_request_and_on_every_redirect_hop()
    {
        // #1255: every request of one Validation, the redirect it follows included, names the
        // product and its major and minor version and accepts any media type, and none names a Referer.
        using TcpListener listener = new(IPAddress.Loopback, 0);
        listener.Start();
        int port = ((IPEndPoint)listener.LocalEndpoint).Port;
        Task<string[]> serving = AnswerInTurnAsync(
            listener,
            [
                "HTTP/1.1 302 Found\r\nLocation: http://www.example.test/next\r\nContent-Length: 0\r\n\r\n",
                "HTTP/1.1 200 OK\r\nContent-Length: 16\r\n\r\ntoken.thumbprint",
            ],
            TestContext.Current.CancellationToken);
        using HttpClient client = new(OutboundHttpPolicy.CreateHandler());
        OutboundHttpPolicy.Configure(client, new Version(1, 2, 3, 4));
        Http01ChallengeValidator validator = new(
            new LoopbackProbe(new OutboundHttpProbe(client), port),
            new StubAddressResolver(),
            ValidationTargets.Policy(),
            TimeProvider.System);

        ChallengeValidationOutcome outcome = await validator.ValidateAsync(
            new ChallengeValidationRequest(new Identifier(IdentifierType.Dns, "www.example.test"), "token", "token.thumbprint"),
            TestContext.Current.CancellationToken);
        string[] requests = await serving.WaitAsync(s_servingWait, TestContext.Current.CancellationToken);

        Assert.Null(outcome.Error);
        Assert.StartsWith("GET /.well-known/acme-challenge/token HTTP/1.1\r\n", requests[0], StringComparison.Ordinal);
        Assert.StartsWith("GET /next HTTP/1.1\r\n", requests[1], StringComparison.Ordinal);
        Assert.All(requests, request =>
        {
            string[] lines = request.Split("\r\n");
            Assert.Contains("User-Agent: TameMyCerts-ACME-Server/1.2", lines);
            Assert.Contains("Accept: */*", lines);
            Assert.DoesNotContain(lines, line => line.StartsWith("Referer:", StringComparison.OrdinalIgnoreCase));
        });
    }

    /// <summary>Answers one request per connection, each with the next response, and returns the request heads.</summary>
    private static async Task<string[]> AnswerInTurnAsync(TcpListener listener, string[] responses, CancellationToken cancellationToken)
    {
        List<string> requests = [];

        foreach (string response in responses)
        {
            using TcpClient client = await listener.AcceptTcpClientAsync(cancellationToken);
            NetworkStream stream = client.GetStream();
            byte[] buffer = new byte[8192];
            StringBuilder head = new();

            while (!head.ToString().Contains("\r\n\r\n", StringComparison.Ordinal))
            {
                int read = await stream.ReadAsync(buffer, cancellationToken);

                if (read is 0)
                {
                    break;
                }

                head.Append(Encoding.ASCII.GetString(buffer, 0, read));
            }

            requests.Add(head.ToString());
            await stream.WriteAsync(Encoding.ASCII.GetBytes(response), cancellationToken);
            client.Client.Shutdown(SocketShutdown.Both);
        }

        return [.. requests];
    }

    private static async Task AnswerOnceAsync(TcpListener listener, string response, CancellationToken cancellationToken)
    {
        using TcpClient client = await listener.AcceptTcpClientAsync(cancellationToken);
        NetworkStream stream = client.GetStream();
        _ = await stream.ReadAsync(new byte[8192], cancellationToken);
        await stream.WriteAsync(Encoding.ASCII.GetBytes(response), cancellationToken);
        client.Client.Shutdown(SocketShutdown.Both);
    }
}
