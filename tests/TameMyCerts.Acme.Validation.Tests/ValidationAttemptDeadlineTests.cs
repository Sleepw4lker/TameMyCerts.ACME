using System.Net;
using Microsoft.Extensions.Time.Testing;
using TameMyCerts.Acme.Domain.Orders;
using TameMyCerts.Acme.Validation.Ports;

namespace TameMyCerts.Acme.Validation.Tests;

/// <summary>
/// The thirty seconds one Validation attempt has, driven on a fake clock: a probe or resolver that
/// waits on its token for as long as it is let is cancelled when the attempt's time runs out, not a
/// tick before, and the attempt ends with the timeout outcome rather than hanging.
/// </summary>
public sealed class ValidationAttemptDeadlineTests
{
    private const string Token = "evaGxfADs6pSRb2LAv9IZf17Dt3juxGJ-PCt92wr-oA";
    private const string KeyAuthorization = Token + ".nDNtTFB6VKzMzOSxRMlAe1Y5A7KCa0Cbqe8XAhcSGV0";

    private static readonly Identifier s_dnsName = new(IdentifierType.Dns, "www.example.test");

    private static ChallengeValidationRequest Request() => new(s_dnsName, Token, KeyAuthorization);

    [Fact]
    public async Task An_http_01_attempt_cancels_a_fetch_that_has_not_answered_after_30_seconds()
    {
        FakeTimeProvider clock = new();
        Stall stall = new();
        Http01ChallengeValidator validator = new(
            new StallingHttpProbe(stall),
            new StubAddressResolver(),
            ValidationTargets.Policy(),
            clock);

        ChallengeValidationOutcome outcome = await RunOutAsync(
            validator.ValidateAsync(Request(), TestContext.Current.CancellationToken),
            stall,
            clock,
            OutboundHttpPolicy.Timeout);

        Assert.Equal(
            new ChallengeError(
                "urn:ietf:params:acme:error:connection",
                $"Fetching http://www.example.test/.well-known/acme-challenge/{Token} timed out after 30 seconds."),
            outcome.Error);
    }

    [Fact]
    public async Task A_dns_01_attempt_cancels_a_lookup_that_has_not_answered_after_30_seconds()
    {
        FakeTimeProvider clock = new();
        Stall stall = new();
        Dns01ChallengeValidator validator = new(new StallingDnsResolver(stall), ValidationTargets.Policy(), clock);

        ChallengeValidationOutcome outcome = await RunOutAsync(
            validator.ValidateAsync(Request(), TestContext.Current.CancellationToken),
            stall,
            clock,
            DnsQueryPolicy.AttemptTimeout);

        Assert.Equal(
            new ChallengeError(
                "urn:ietf:params:acme:error:dns",
                "Looking up _acme-challenge.www.example.test timed out after 30 seconds."),
            outcome.Error);
    }

    [Fact]
    public async Task A_tls_alpn_01_attempt_cancels_a_handshake_that_has_not_completed_after_30_seconds()
    {
        FakeTimeProvider clock = new();
        Stall stall = new();
        TlsAlpn01ChallengeValidator validator = new(
            new StallingTlsAlpnProbe(stall),
            new StubAddressResolver(),
            ValidationTargets.Policy(),
            clock);

        ChallengeValidationOutcome outcome = await RunOutAsync(
            validator.ValidateAsync(Request(), TestContext.Current.CancellationToken),
            stall,
            clock,
            TlsAlpnPolicy.Timeout);

        Assert.Equal(
            new ChallengeError(
                "urn:ietf:params:acme:error:connection",
                "www.example.test:443 did not complete a TLS handshake within 30 seconds."),
            outcome.Error);
    }

    /// <summary>
    /// Waits for the stalled call, moves the clock to a tick short of the timeout and then onto it,
    /// and checks that the call's token was cancelled at the timeout and not before.
    /// </summary>
    private static async Task<ChallengeValidationOutcome> RunOutAsync(
        Task<ChallengeValidationOutcome> validation,
        Stall stall,
        FakeTimeProvider clock,
        TimeSpan timeout)
    {
        CancellationToken observed = await stall.Entered.Task.WaitAsync(TimeSpan.FromSeconds(30), TestContext.Current.CancellationToken);

        clock.Advance(timeout - TimeSpan.FromTicks(1));
        Assert.False(observed.IsCancellationRequested);
        Assert.False(validation.IsCompleted);

        clock.Advance(TimeSpan.FromTicks(1));
        Assert.True(observed.IsCancellationRequested);

        ChallengeValidationOutcome outcome = await validation.WaitAsync(TimeSpan.FromSeconds(30), TestContext.Current.CancellationToken);
        Assert.True(stall.SawCancellation);
        return outcome;
    }

    /// <summary>A call that never answers: it waits on its token until the token is cancelled.</summary>
    private sealed class Stall
    {
        /// <summary>The token the stalled call was given, once it has been made.</summary>
        public TaskCompletionSource<CancellationToken> Entered { get; } =
            new(TaskCreationOptions.RunContinuationsAsynchronously);

        /// <summary>Whether the stalled call ended because its token was cancelled.</summary>
        public bool SawCancellation { get; private set; }

        public async Task<T> WaitAsync<T>(CancellationToken cancellationToken)
        {
            Entered.TrySetResult(cancellationToken);

            try
            {
                await Task.Delay(Timeout.Infinite, cancellationToken);
            }
            catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
            {
                SawCancellation = true;
                throw;
            }

            throw new InvalidOperationException("An infinite wait ended without its token being cancelled.");
        }
    }

    private sealed class StallingHttpProbe(Stall stall) : IOutboundHttpProbe
    {
        public Task<OutboundHttpResponse> FetchAsync(OutboundHttpTarget target, CancellationToken cancellationToken) =>
            stall.WaitAsync<OutboundHttpResponse>(cancellationToken);
    }

    private sealed class StallingTlsAlpnProbe(Stall stall) : ITlsAlpnProbe
    {
        public Task<TlsAlpnHandshake> HandshakeAsync(TlsAlpnTarget target, CancellationToken cancellationToken) =>
            stall.WaitAsync<TlsAlpnHandshake>(cancellationToken);
    }

    private sealed class StallingDnsResolver(Stall stall) : IDnsResolver
    {
        public Task<DnsAnswer> QueryAsync(string name, DnsRecordType type, CancellationToken cancellationToken) =>
            stall.WaitAsync<DnsAnswer>(cancellationToken);

        public Task<DnsAnswer> QueryServerAsync(IPAddress server, string name, DnsRecordType type, CancellationToken cancellationToken) =>
            stall.WaitAsync<DnsAnswer>(cancellationToken);
    }
}
