using System.Net;
using TameMyCerts.Acme.Server.Tests.Harness;

namespace TameMyCerts.Acme.Server.Tests.Endpoints;

/// <summary>
/// Retention derived from purpose (ADR 0021): a pending Authorization is worth two hours, a valid
/// Authorization and an Order a week. Expiry is what a client observes on its next read; nothing
/// has to run for it to happen.
/// </summary>
public sealed class ExpiryTests
{
    private const string DnsName = "www.example.test";

    private static AcmeServerHarness Harness() =>
        new AcmeServerHarness().WithCertificationAuthority(
            "CONTOSO-ISSUING-CA",
            new CertificateTemplateSpec("AcmeWebServer"));

    [Fact]
    public async Task A_pending_Authorization_expires_after_two_hours_and_takes_its_Order_with_it()
    {
        using AcmeServerHarness harness = Harness();
        using AcmeTestClient client = new(harness);
        await client.RegisterAsync(TestContext.Current.CancellationToken);
        AcmeResponse order = await client.NewOrderAsync(
            """{"identifiers":[{"type":"dns","value":"www.example.test"}]}""",
            TestContext.Current.CancellationToken);
        string authorizationUrl = RawJson.Strings(order.Body, "authorizations").Single();

        harness.Clock.Advance(TimeSpan.FromHours(2) - TimeSpan.FromSeconds(1));
        AcmeResponse stillPending = await client.PostAsync(authorizationUrl, "", TestContext.Current.CancellationToken);
        harness.Clock.Advance(TimeSpan.FromSeconds(1));
        AcmeResponse expired = await client.PostAsync(authorizationUrl, "", TestContext.Current.CancellationToken);
        AcmeResponse invalid = await client.PostAsync(order.Location!, "", TestContext.Current.CancellationToken);

        Assert.Contains("\"status\":\"pending\",\"expires\":\"2026-03-01T14:00:00Z\"", stillPending.Body);
        Assert.Contains("\"status\":\"expired\",\"expires\":\"2026-03-01T14:00:00Z\"", expired.Body);
        Assert.StartsWith("""{"status":"pending","expires":"2026-03-01T14:00:00Z",""", order.Body);
        Assert.StartsWith("""{"status":"invalid","expires":"2026-03-01T14:00:00Z",""", invalid.Body);
    }

    [Fact]
    public async Task A_Challenge_of_an_expired_Authorization_cannot_be_attempted()
    {
        using AcmeServerHarness harness = Harness();
        using AcmeTestClient client = new(harness);
        await client.RegisterAsync(TestContext.Current.CancellationToken);
        AcmeResponse order = await client.NewOrderAsync(
            """{"identifiers":[{"type":"dns","value":"www.example.test"}]}""",
            TestContext.Current.CancellationToken);
        string authorizationUrl = RawJson.Strings(order.Body, "authorizations").Single();
        AcmeResponse authorization = await client.PostAsync(authorizationUrl, "", TestContext.Current.CancellationToken);
        AcmeChallenge challenge = AcmeTestClient.ChallengeOf(authorization.Body, "http-01");

        harness.Clock.Advance(TimeSpan.FromHours(2));
        AcmeResponse refused = await client.PostAsync(challenge.Url, "{}", TestContext.Current.CancellationToken);

        Assert.Equal(HttpStatusCode.BadRequest, refused.StatusCode);
        Assert.Equal(
            """{"type":"urn:ietf:params:acme:error:malformed","detail":"The Authorization is expired; only a Challenge of a pending Authorization can be attempted. Place a new Order.","status":400}""",
            refused.Body);
    }

    [Fact]
    public async Task A_queued_Challenge_whose_Authorization_expired_before_its_attempt_leaves_the_queue_with_the_reason()
    {
        using AcmeServerHarness harness = Harness();
        using AcmeTestClient client = new(harness);
        await client.RegisterAsync(TestContext.Current.CancellationToken);
        AcmeChallenge challenge = await client.StartHttpChallengeAsync(DnsName, TestContext.Current.CancellationToken);

        harness.Clock.Advance(TimeSpan.FromHours(2));
        await harness.RunBackgroundCycleAsync(TestContext.Current.CancellationToken);
        AcmeResponse failed = await client.PostAsync(challenge.Url, "", TestContext.Current.CancellationToken);

        Assert.Empty(harness.OutboundHttpProbe.Requests);
        Assert.Contains("\"status\":\"invalid\",\"token\"", failed.Body);
        Assert.Contains(
            """
            "error":{"type":"urn:ietf:params:acme:error:unauthorized","detail":"The Authorization was expired before this Challenge was attempted."}
            """,
            failed.Body);
    }

    [Fact]
    public async Task A_valid_Authorization_expires_seven_days_after_it_was_validated()
    {
        using AcmeServerHarness harness = Harness();
        using AcmeTestClient client = new(harness);
        await client.RegisterAsync(TestContext.Current.CancellationToken);
        harness.Clock.Advance(TimeSpan.FromHours(1));
        AcmeChallenge challenge = await client.ProveControlOverHttpAsync(harness, DnsName, TestContext.Current.CancellationToken);

        harness.Clock.Advance(TimeSpan.FromDays(7) - TimeSpan.FromSeconds(1));
        AcmeResponse stillValid = await client.PostAsync(challenge.AuthorizationUrl!, "", TestContext.Current.CancellationToken);
        harness.Clock.Advance(TimeSpan.FromSeconds(1));
        AcmeResponse expired = await client.PostAsync(challenge.AuthorizationUrl!, "", TestContext.Current.CancellationToken);

        Assert.Contains("\"status\":\"valid\",\"expires\":\"2026-03-08T13:00:00Z\"", stillValid.Body);
        Assert.Contains("\"status\":\"expired\",\"expires\":\"2026-03-08T13:00:00Z\"", expired.Body);
    }

    [Fact]
    public async Task An_Order_expires_seven_days_after_it_was_placed_even_while_its_Authorization_is_good()
    {
        using AcmeServerHarness harness = Harness();
        using AcmeTestClient client = new(harness);
        await client.RegisterAsync(TestContext.Current.CancellationToken);
        AcmeResponse order = await client.NewOrderAsync(
            """{"identifiers":[{"type":"dns","value":"www.example.test"}]}""",
            TestContext.Current.CancellationToken);
        string authorizationUrl = RawJson.Strings(order.Body, "authorizations").Single();
        AcmeResponse authorization = await client.PostAsync(authorizationUrl, "", TestContext.Current.CancellationToken);
        AcmeChallenge challenge = AcmeTestClient.ChallengeOf(authorization.Body, "http-01");
        harness.Clock.Advance(TimeSpan.FromHours(1));
        client.PublishHttpResponse(harness, DnsName, challenge);
        await client.PostAsync(challenge.Url, "{}", TestContext.Current.CancellationToken);
        await harness.RunBackgroundCycleAsync(TestContext.Current.CancellationToken);

        harness.Clock.Advance(TimeSpan.FromDays(7) - TimeSpan.FromHours(1) - TimeSpan.FromSeconds(1));
        AcmeResponse ready = await client.PostAsync(order.Location!, "", TestContext.Current.CancellationToken);
        harness.Clock.Advance(TimeSpan.FromSeconds(1));
        AcmeResponse expired = await client.PostAsync(order.Location!, "", TestContext.Current.CancellationToken);
        AcmeResponse authorizationStillValid = await client.PostAsync(authorizationUrl, "", TestContext.Current.CancellationToken);

        Assert.StartsWith("""{"status":"ready","expires":"2026-03-08T12:00:00Z",""", ready.Body);
        Assert.StartsWith("""{"status":"invalid","expires":"2026-03-08T12:00:00Z",""", expired.Body);
        Assert.Contains("\"status\":\"valid\",\"expires\"", authorizationStillValid.Body);
    }
}
