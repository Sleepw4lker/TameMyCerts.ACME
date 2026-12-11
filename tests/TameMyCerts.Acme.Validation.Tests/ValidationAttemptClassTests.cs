using System.Net;
using System.Net.Sockets;
using System.Security.Authentication;
using Microsoft.Extensions.Time.Testing;
using TameMyCerts.Acme.Domain.Orders;
using TameMyCerts.Acme.Domain.Ports;
using TameMyCerts.Acme.Validation.Ports;

namespace TameMyCerts.Acme.Validation.Tests;

/// <summary>
/// The failure class each validator gives an attempt, and the address and fallback it records: what
/// the egress aggregator counts (ADR 0009). The problem documents are pinned by each validator's
/// own tests, which this class leaves alone; here only the class and the connection are asserted.
/// </summary>
public sealed class ValidationAttemptClassTests
{
    private const string Token = "evaGxfADs6pSRb2LAv9IZf17Dt3juxGJ-PCt92wr-oA";
    private const string KeyAuthorization = Token + ".nDNtTFB6VKzMzOSxRMlAe1Y5A7KCa0Cbqe8XAhcSGV0";

    /// <summary>SHA-256 of the key authorization, base64url: the dns-01 record.</summary>
    private const string ExpectedRecord = "TE62WnpqR21LPRjrGTvLmWiKyMocKenoifglA-8flAw";

    private const string ChallengeName = "_acme-challenge.www.example.test";

    private static readonly Identifier s_dnsName = new(IdentifierType.Dns, "www.example.test");
    private static readonly IPAddress s_ipv4 = IPAddress.Parse("192.0.2.10");
    private static readonly IPAddress s_ipv6 = IPAddress.Parse("2001:db8::10");
    private static readonly IPAddress s_nameServer = IPAddress.Parse("192.0.2.53");
    private static readonly IPAddress s_secondNameServer = IPAddress.Parse("192.0.2.54");

    private static ChallengeValidationRequest Request() => new(s_dnsName, Token, KeyAuthorization);

    private static StubAddressResolver DualStack() => new() { Default = [s_ipv4, s_ipv6] };

    private static Task<ChallengeValidationOutcome> Http01Async(IOutboundHttpProbe probe, StubAddressResolver? resolver = null, TimeProvider? clock = null) =>
        new Http01ChallengeValidator(probe, resolver ?? new StubAddressResolver(), ValidationTargets.Policy(), clock ?? TimeProvider.System)
            .ValidateAsync(Request(), TestContext.Current.CancellationToken);

    private static Task<ChallengeValidationOutcome> TlsAlpn01Async(ITlsAlpnProbe probe, StubAddressResolver? resolver = null, TimeProvider? clock = null) =>
        new TlsAlpn01ChallengeValidator(probe, resolver ?? new StubAddressResolver(), ValidationTargets.Policy(), clock ?? TimeProvider.System)
            .ValidateAsync(Request(), TestContext.Current.CancellationToken);

    private static Task<ChallengeValidationOutcome> Dns01Async(IDnsResolver resolver, TimeProvider? clock = null) =>
        new Dns01ChallengeValidator(resolver, ValidationTargets.Policy(), clock ?? TimeProvider.System)
            .ValidateAsync(Request(), TestContext.Current.CancellationToken);

    // http-01

    [Fact]
    public async Task An_http_01_success_is_classed_as_one_with_the_address_it_connected_to()
    {
        ConnectingHttpProbe probe = new(_ => null) { Response = new OutboundHttpResponse(200, KeyAuthorization) };

        ChallengeValidationOutcome outcome = await Http01Async(probe);

        Assert.True(outcome.Succeeded);
        Assert.Equal(ValidationAttemptClass.Success, outcome.Class);
        Assert.Equal(s_ipv4, outcome.Address);
        Assert.Null(outcome.EarlierAddressFailure);
        Assert.Null(outcome.Zone);
    }

    [Fact]
    public async Task An_http_01_success_over_IPv4_after_IPv6_timed_out_records_the_fallback()
    {
        ConnectingHttpProbe probe = new(address => address.AddressFamily is AddressFamily.InterNetworkV6 ? SocketError.TimedOut : null)
        {
            Response = new OutboundHttpResponse(200, KeyAuthorization),
        };

        ChallengeValidationOutcome outcome = await Http01Async(probe, DualStack());

        Assert.Equal(ValidationAttemptClass.Success, outcome.Class);
        Assert.Equal(s_ipv4, outcome.Address);
        Assert.Equal(ValidationAttemptClass.ConnectTimeout, outcome.EarlierAddressFailure);
    }

    [Theory]
    [InlineData(SocketError.TimedOut, ValidationAttemptClass.ConnectTimeout)]
    [InlineData(SocketError.NetworkUnreachable, ValidationAttemptClass.NetworkUnreachable)]
    [InlineData(SocketError.HostUnreachable, ValidationAttemptClass.HostUnreachable)]
    [InlineData(SocketError.ConnectionRefused, ValidationAttemptClass.Refused)]
    [InlineData(SocketError.AccessDenied, ValidationAttemptClass.Other)]
    public async Task An_http_01_connection_that_failed_is_classed_by_how(SocketError error, ValidationAttemptClass expected)
    {
        ChallengeValidationOutcome outcome = await Http01Async(new ConnectingHttpProbe(_ => error));

        Assert.Equal(AcmeConnection, outcome.Error!.Type);
        Assert.Equal(expected, outcome.Class);
        Assert.Equal(s_ipv4, outcome.Address);
    }

    [Fact]
    public async Task Network_unreachable_and_host_unreachable_are_told_apart_though_the_error_names_both_alike()
    {
        ChallengeValidationOutcome network = await Http01Async(new ConnectingHttpProbe(_ => SocketError.NetworkUnreachable));
        ChallengeValidationOutcome host = await Http01Async(new ConnectingHttpProbe(_ => SocketError.HostUnreachable));

        Assert.Equal(network.Error, host.Error);
        Assert.NotEqual(network.Class, host.Class);
    }

    [Theory]
    [InlineData(HttpRequestError.SecureConnectionError, true, ValidationAttemptClass.Tls)]
    [InlineData(HttpRequestError.ResponseEnded, true, ValidationAttemptClass.HttpAnswer)]
    [InlineData(HttpRequestError.ConnectionError, false, ValidationAttemptClass.Other)]
    public async Task An_http_01_transport_failure_is_classed_by_the_layer_it_reached(HttpRequestError error, bool connected, ValidationAttemptClass expected)
    {
        ConnectingHttpProbe probe = new(_ => null)
        {
            Connects = connected,
            Failure = new HttpRequestException(error, "Exception from 198.51.100.99"),
        };

        ChallengeValidationOutcome outcome = await Http01Async(probe);

        Assert.Equal(expected, outcome.Class);
    }

    [Fact]
    public async Task An_http_01_body_that_broke_off_is_an_answer()
    {
        ConnectingHttpProbe probe = new(_ => null) { Failure = new IOException("Exception from 198.51.100.99") };

        ChallengeValidationOutcome outcome = await Http01Async(probe);

        Assert.Equal(ValidationAttemptClass.HttpAnswer, outcome.Class);
    }

    [Theory]
    [InlineData(404)]
    [InlineData(200)]
    public async Task An_http_01_host_that_answered_without_the_key_authorization_is_an_answer(int status)
    {
        ConnectingHttpProbe probe = new(_ => null) { Response = new OutboundHttpResponse(status, "not it") };

        ChallengeValidationOutcome outcome = await Http01Async(probe);

        Assert.False(outcome.Succeeded);
        Assert.Equal(ValidationAttemptClass.HttpAnswer, outcome.Class);
    }

    [Theory]
    [InlineData(null)]
    [InlineData("ftp://www.example.test/")]
    public async Task An_http_01_redirect_that_cannot_be_followed_is_an_answer(string? location)
    {
        ConnectingHttpProbe probe = new(_ => null) { Response = new OutboundHttpResponse(302, string.Empty, location) };

        ChallengeValidationOutcome outcome = await Http01Async(probe);

        Assert.Equal(ValidationAttemptClass.HttpAnswer, outcome.Class);
    }

    [Fact]
    public async Task An_http_01_redirect_loop_is_an_answer()
    {
        ConnectingHttpProbe probe = new(_ => null)
        {
            Response = new OutboundHttpResponse(302, string.Empty, "http://www.example.test/.well-known/acme-challenge/" + Token),
        };

        ChallengeValidationOutcome outcome = await Http01Async(probe);

        Assert.Equal(ValidationAttemptClass.HttpAnswer, outcome.Class);
    }

    [Fact]
    public async Task An_http_01_name_that_does_not_resolve_reached_no_target()
    {
        ChallengeValidationOutcome outcome = await Http01Async(
            new ConnectingHttpProbe(_ => null),
            new StubAddressResolver { Failure = new SocketException((int)SocketError.HostNotFound) });

        Assert.Equal(ValidationAttemptClass.Other, outcome.Class);
        Assert.Null(outcome.Address);
    }

    [Fact]
    public async Task An_http_01_target_this_server_does_not_validate_against_reached_no_target()
    {
        ChallengeValidationOutcome outcome = await Http01Async(
            new ConnectingHttpProbe(_ => null),
            new StubAddressResolver { Default = [IPAddress.Loopback] });

        Assert.Equal(ValidationAttemptClass.Other, outcome.Class);
    }

    [Fact]
    public async Task An_http_01_attempt_whose_time_ran_out_while_connecting_is_a_connect_timeout()
    {
        FakeTimeProvider clock = new();
        Task<ChallengeValidationOutcome> attempt = Http01Async(new ConnectingHttpProbe(_ => null) { StallConnect = true }, clock: clock);

        ChallengeValidationOutcome outcome = await RunOutAsync(attempt, clock);

        Assert.Equal(ValidationAttemptClass.ConnectTimeout, outcome.Class);
        Assert.Equal(s_ipv4, outcome.Address);
    }

    [Fact]
    public async Task An_http_01_attempt_whose_time_ran_out_waiting_for_the_answer_is_an_answer()
    {
        FakeTimeProvider clock = new();
        Task<ChallengeValidationOutcome> attempt = Http01Async(new ConnectingHttpProbe(_ => null) { StallAnswer = true }, clock: clock);

        ChallengeValidationOutcome outcome = await RunOutAsync(attempt, clock);

        Assert.Equal(ValidationAttemptClass.HttpAnswer, outcome.Class);
    }

    // tls-alpn-01

    [Fact]
    public async Task A_tls_alpn_01_success_is_classed_as_one_with_the_fallback_it_took()
    {
        ConnectingTlsAlpnProbe probe = new(address => address.AddressFamily is AddressFamily.InterNetworkV6 ? SocketError.NetworkUnreachable : null)
        {
            Result = new TlsAlpnHandshake(
                TlsAlpnPolicy.ApplicationProtocol,
                SslProtocols.Tls13,
                new ValidationCertificateBuilder().WithDnsName("www.example.test").WithKeyAuthorization(KeyAuthorization).BuildDer()),
        };

        ChallengeValidationOutcome outcome = await TlsAlpn01Async(probe, DualStack());

        Assert.True(outcome.Succeeded);
        Assert.Equal(ValidationAttemptClass.Success, outcome.Class);
        Assert.Equal(s_ipv4, outcome.Address);
        Assert.Equal(ValidationAttemptClass.NetworkUnreachable, outcome.EarlierAddressFailure);
    }

    [Theory]
    [InlineData(SocketError.TimedOut, ValidationAttemptClass.ConnectTimeout)]
    [InlineData(SocketError.HostUnreachable, ValidationAttemptClass.HostUnreachable)]
    [InlineData(SocketError.ConnectionRefused, ValidationAttemptClass.Refused)]
    public async Task A_tls_alpn_01_connection_that_failed_is_classed_by_how(SocketError error, ValidationAttemptClass expected)
    {
        ChallengeValidationOutcome outcome = await TlsAlpn01Async(new ConnectingTlsAlpnProbe(_ => error));

        Assert.Equal(expected, outcome.Class);
        Assert.Equal(s_ipv4, outcome.Address);
    }

    [Fact]
    public async Task A_tls_alpn_01_handshake_that_failed_or_broke_off_or_presented_the_wrong_thing_is_tls()
    {
        ChallengeValidationOutcome refused = await TlsAlpn01Async(new ConnectingTlsAlpnProbe(_ => null) { Failure = new AuthenticationException() });
        ChallengeValidationOutcome brokeOff = await TlsAlpn01Async(new ConnectingTlsAlpnProbe(_ => null) { Failure = new IOException() });
        ChallengeValidationOutcome wrong = await TlsAlpn01Async(new ConnectingTlsAlpnProbe(_ => null)
        {
            Result = new TlsAlpnHandshake(null, SslProtocols.Tls13, null),
        });

        Assert.All([refused, brokeOff, wrong], outcome => Assert.Equal(ValidationAttemptClass.Tls, outcome.Class));
        Assert.All([refused, brokeOff, wrong], outcome => Assert.Equal(s_ipv4, outcome.Address));
    }

    [Fact]
    public async Task A_tls_alpn_01_name_without_an_address_reached_no_target()
    {
        ChallengeValidationOutcome outcome = await TlsAlpn01Async(new ConnectingTlsAlpnProbe(_ => null), new StubAddressResolver { Default = [] });

        Assert.Equal(ValidationAttemptClass.Other, outcome.Class);
    }

    [Fact]
    public async Task A_tls_alpn_01_attempt_whose_time_ran_out_while_connecting_is_a_connect_timeout()
    {
        FakeTimeProvider clock = new();
        Task<ChallengeValidationOutcome> attempt = TlsAlpn01Async(new ConnectingTlsAlpnProbe(_ => null) { StallConnect = true }, clock: clock);

        ChallengeValidationOutcome outcome = await RunOutAsync(attempt, clock);

        Assert.Equal(ValidationAttemptClass.ConnectTimeout, outcome.Class);
    }

    [Fact]
    public async Task A_tls_alpn_01_attempt_whose_time_ran_out_in_the_handshake_is_tls()
    {
        FakeTimeProvider clock = new();
        Task<ChallengeValidationOutcome> attempt = TlsAlpn01Async(new ConnectingTlsAlpnProbe(_ => null) { StallAnswer = true }, clock: clock);

        ChallengeValidationOutcome outcome = await RunOutAsync(attempt, clock);

        Assert.Equal(ValidationAttemptClass.Tls, outcome.Class);
    }

    // dns-01 and dns-persist-01

    [Fact]
    public async Task A_dns_01_success_is_classed_as_one_with_the_zone_it_read()
    {
        StubResolver resolver = new StubResolver()
            .WithZone("example.test", "ns1.example.test", s_nameServer)
            .WithTextRecord(s_nameServer, ChallengeName, ExpectedRecord);

        ChallengeValidationOutcome outcome = await Dns01Async(resolver);

        Assert.True(outcome.Succeeded);
        Assert.Equal(ValidationAttemptClass.Success, outcome.Class);
        Assert.Equal("example.test", outcome.Zone);
        Assert.Null(outcome.Address);
    }

    [Theory]
    [InlineData(DnsQueryFailure.TimedOut, ValidationAttemptClass.DnsNoAnswer)]
    [InlineData(DnsQueryFailure.Unreachable, ValidationAttemptClass.DnsNoAnswer)]
    [InlineData(DnsQueryFailure.Refused, ValidationAttemptClass.Refused)]
    [InlineData(DnsQueryFailure.Unreadable, ValidationAttemptClass.DnsAnswer)]
    [InlineData(DnsQueryFailure.NotQueryable, ValidationAttemptClass.Other)]
    public async Task A_dns_01_authoritative_name_server_that_did_not_answer_is_classed_by_how(DnsQueryFailure failure, ValidationAttemptClass expected)
    {
        StubResolver resolver = new StubResolver().WithZone("example.test", "ns1.example.test", s_nameServer);
        resolver.ServerFailures[s_nameServer] = new DnsQueryException(failure, "Exception from 198.51.100.99");

        ChallengeValidationOutcome outcome = await Dns01Async(resolver);

        Assert.Equal(expected, outcome.Class);
        Assert.Equal("example.test", outcome.Zone);
    }

    [Fact]
    public async Task A_dns_01_failure_of_the_host_s_own_resolvers_is_not_the_authoritative_path_s()
    {
        // The two share the DNS problem type and wording; only the authoritative path is counted
        // against TCP port 53 (Admin Event 6442).
        StubResolver resolver = new() { RecursiveFailure = new DnsQueryException(DnsQueryFailure.TimedOut, "Exception from 198.51.100.99") };

        ChallengeValidationOutcome outcome = await Dns01Async(resolver);

        Assert.Equal(ValidationAttemptClass.Other, outcome.Class);
        Assert.Null(outcome.Zone);
    }

    [Fact]
    public async Task A_dns_01_answer_that_did_not_prove_control_is_an_answer_even_beside_a_server_that_did_not_answer()
    {
        StubResolver resolver = new StubResolver()
            .WithZone("example.test", "ns1.example.test", s_nameServer, s_secondNameServer)
            .WithTextRecord(s_secondNameServer, ChallengeName, "not it");
        resolver.ServerFailures[s_nameServer] = new DnsQueryException(DnsQueryFailure.TimedOut, "Exception from 198.51.100.99");

        ChallengeValidationOutcome outcome = await Dns01Async(resolver);

        Assert.Equal(ValidationAttemptClass.DnsAnswer, outcome.Class);
        Assert.Equal("example.test", outcome.Zone);
    }

    [Fact]
    public async Task A_dns_01_answer_without_authority_is_an_answer()
    {
        StubResolver resolver = new StubResolver()
            .WithZone("example.test", "ns1.example.test", s_nameServer)
            .WithoutAuthority(s_nameServer);

        ChallengeValidationOutcome outcome = await Dns01Async(resolver);

        Assert.Equal(ValidationAttemptClass.DnsAnswer, outcome.Class);
    }

    [Fact]
    public async Task A_dns_01_zone_without_name_server_records_reached_no_target()
    {
        ChallengeValidationOutcome outcome = await Dns01Async(new StubResolver());

        Assert.Equal(ValidationAttemptClass.Other, outcome.Class);
        Assert.Null(outcome.Zone);
    }

    [Fact]
    public async Task A_dns_01_attempt_whose_time_ran_out_before_asking_a_name_server_reached_no_target()
    {
        FakeTimeProvider clock = new();
        Task<ChallengeValidationOutcome> attempt = Dns01Async(new StallingResolver(stallRecursive: true), clock);

        ChallengeValidationOutcome outcome = await RunOutAsync(attempt, clock);

        Assert.Equal(ValidationAttemptClass.Other, outcome.Class);
        Assert.Null(outcome.Zone);
    }

    [Fact]
    public async Task A_dns_01_attempt_whose_time_ran_out_waiting_on_the_zone_s_servers_got_no_answer()
    {
        FakeTimeProvider clock = new();
        Task<ChallengeValidationOutcome> attempt = Dns01Async(new StallingResolver(stallRecursive: false), clock);

        ChallengeValidationOutcome outcome = await RunOutAsync(attempt, clock);

        Assert.Equal(ValidationAttemptClass.DnsNoAnswer, outcome.Class);
        Assert.Equal("example.test", outcome.Zone);
    }

    [Fact]
    public async Task A_dns_01_attempt_whose_time_ran_out_after_one_of_the_zone_s_servers_answered_is_an_answer()
    {
        FakeTimeProvider clock = new();
        Task<ChallengeValidationOutcome> attempt = Dns01Async(new StallingResolver(stallRecursive: false, answerFirst: true), clock);

        ChallengeValidationOutcome outcome = await RunOutAsync(attempt, clock);

        Assert.Equal(ValidationAttemptClass.DnsAnswer, outcome.Class);
    }

    [Fact]
    public async Task A_dns_persist_01_attempt_is_classed_by_the_same_lookup()
    {
        StubResolver resolver = new StubResolver().WithZone("example.test", "ns1.example.test", s_nameServer);
        resolver.ServerFailures[s_nameServer] = new DnsQueryException(DnsQueryFailure.TimedOut, "Exception from 198.51.100.99");
        ValidationOptions settings = new();
        StubServerUrls urls = new("https://acme.contoso.test/");
        DnsPersist01ChallengeValidator validator = new(
            resolver,
            ValidationTargets.Policy(settings),
            new NoKeyHistory(),
            new DnsPersistIssuers(new StaticOptionsMonitor(settings), urls, ChallengeOffers.Of(settings, "dns-01", "dns-persist-01")),
            urls,
            new FakeTimeProvider());

        ChallengeValidationOutcome outcome = await validator.ValidateAsync(
            new ChallengeValidationRequest(s_dnsName, Token, KeyAuthorization, "account-1"),
            TestContext.Current.CancellationToken);

        Assert.Equal(ValidationAttemptClass.DnsNoAnswer, outcome.Class);
        Assert.Equal("example.test", outcome.Zone);
    }

    private const string AcmeConnection = "urn:ietf:params:acme:error:connection";

    /// <summary>Moves the fake clock past the attempt's thirty seconds once the attempt is waiting, and returns its outcome.</summary>
    private static async Task<ChallengeValidationOutcome> RunOutAsync(Task<ChallengeValidationOutcome> attempt, FakeTimeProvider clock)
    {
        while (!attempt.IsCompleted)
        {
            clock.Advance(TimeSpan.FromSeconds(31));
            await Task.WhenAny(attempt, Task.Delay(10, TestContext.Current.CancellationToken));
        }

        return await attempt;
    }

    /// <summary>
    /// Connects the way the adapter does, through <see cref="AddressFallback"/> with the attempt's
    /// report, to fake connections that fail with the socket error given for an address or succeed
    /// for null; then answers, fails, or waits on its token for ever.
    /// </summary>
    private sealed class ConnectingHttpProbe(Func<IPAddress, SocketError?> connect) : IOutboundHttpProbe
    {
        public OutboundHttpResponse Response { get; init; } = new(404, string.Empty);

        public Exception? Failure { get; init; }

        /// <summary>Whether a connection is made before <see cref="Failure"/> is thrown.</summary>
        public bool Connects { get; init; } = true;

        public bool StallConnect { get; init; }

        public bool StallAnswer { get; init; }

        public async Task<OutboundHttpResponse> FetchAsync(OutboundHttpTarget target, CancellationToken cancellationToken)
        {
            if (Connects)
            {
                try
                {
                    await FakeConnection.ConnectAsync(target.Addresses, connect, StallConnect, target.Report, cancellationToken);
                }
                catch (SocketException exception)
                {
                    // As the HTTP stack wraps what its connect callback threw.
                    throw new HttpRequestException(HttpRequestError.ConnectionError, "Exception from 198.51.100.99", exception);
                }
            }

            if (StallAnswer)
            {
                await Task.Delay(Timeout.Infinite, cancellationToken);
            }

            return Failure is null ? Response : throw Failure;
        }
    }

    private sealed class ConnectingTlsAlpnProbe(Func<IPAddress, SocketError?> connect) : ITlsAlpnProbe
    {
        public TlsAlpnHandshake Result { get; init; } = new(null, SslProtocols.Tls13, null);

        public Exception? Failure { get; init; }

        public bool StallConnect { get; init; }

        public bool StallAnswer { get; init; }

        public async Task<TlsAlpnHandshake> HandshakeAsync(TlsAlpnTarget target, CancellationToken cancellationToken)
        {
            await FakeConnection.ConnectAsync(target.Addresses, connect, StallConnect, target.Report, cancellationToken);

            if (StallAnswer)
            {
                await Task.Delay(Timeout.Infinite, cancellationToken);
            }

            return Failure is null ? Result : throw Failure;
        }
    }

    /// <summary>
    /// The fallback on a budget of its own, whose clock nobody moves: no connection's limit runs out,
    /// so only the attempt's token, which the probe is handed, ends a stalled connect.
    /// </summary>
    private static class FakeConnection
    {
        public static Task<bool> ConnectAsync(
            IReadOnlyList<IPAddress> addresses,
            Func<IPAddress, SocketError?> connect,
            bool stall,
            ConnectionReport? report,
            CancellationToken cancellationToken) =>
            AddressFallback.ConnectAsync(
                addresses,
                async (address, token) =>
                {
                    if (stall)
                    {
                        await Task.Delay(Timeout.Infinite, token);
                    }

                    return connect(address) is SocketError error ? throw new SocketException((int)error) : true;
                },
                new ValidationAttemptBudget(new FakeTimeProvider(), Timeout.InfiniteTimeSpan, cancellationToken),
                report);
    }

    private sealed class NoKeyHistory : IAccountKeyHistory
    {
        public Task<IReadOnlyList<string>> DistinctThumbprintsAsync(string accountId, CancellationToken cancellationToken) =>
            Task.FromResult<IReadOnlyList<string>>([]);
    }

    /// <summary>
    /// The host's resolvers know one zone with two name servers; asking stalls on the host's
    /// resolvers, or on the zone's servers, the first of which may answer without authority first.
    /// </summary>
    private sealed class StallingResolver(bool stallRecursive, bool answerFirst = false) : IDnsResolver
    {
        public async Task<DnsAnswer> QueryAsync(string name, DnsRecordType type, CancellationToken cancellationToken)
        {
            if (stallRecursive)
            {
                await Task.Delay(Timeout.Infinite, cancellationToken);
            }

            return type switch
            {
                DnsRecordType.Ns => new DnsAnswer(DnsAnswer.NoError, false, [new DnsRecord("example.test", DnsRecordType.Ns, "ns1.example.test")]),
                DnsRecordType.A => new DnsAnswer(
                    DnsAnswer.NoError,
                    false,
                    [new DnsRecord("ns1.example.test", DnsRecordType.A, s_nameServer.ToString()), new DnsRecord("ns1.example.test", DnsRecordType.A, s_secondNameServer.ToString())]),
                _ => new DnsAnswer(DnsAnswer.NoError, false, []),
            };
        }

        public async Task<DnsAnswer> QueryServerAsync(IPAddress server, string name, DnsRecordType type, CancellationToken cancellationToken)
        {
            if (answerFirst && server.Equals(s_nameServer))
            {
                return new DnsAnswer(DnsAnswer.NoError, false, []);
            }

            await Task.Delay(Timeout.Infinite, cancellationToken);

            throw new InvalidOperationException("An infinite wait ended without its token being cancelled.");
        }
    }
}
