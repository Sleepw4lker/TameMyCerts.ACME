using System.Net;
using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Diagnostics;
using Microsoft.Extensions.DependencyInjection;
using TameMyCerts.Acme.Domain.Orders;
using TameMyCerts.Acme.Persistence.Stores;
using TameMyCerts.Acme.Server.Tests.Harness;
using Authorization = TameMyCerts.Acme.Domain.Orders.Authorization;

namespace TameMyCerts.Acme.Server.Tests.Endpoints;

/// <summary>
/// Authorization deactivation (RFC 8555 §7.5.2): a client gives up an Authorization it holds,
/// which is then never reused, and takes any Order waiting on it with it.
/// </summary>
public sealed class AuthorizationDeactivationTests
{
    private const string DnsName = "www.example.test";
    private const string OrderPayload = """{"identifiers":[{"type":"dns","value":"www.example.test"}]}""";
    private const string DeactivatePayload = """{"status":"deactivated"}""";

    private static AcmeServerHarness Harness() =>
        new AcmeServerHarness().WithCertificationAuthority(
            "CONTOSO-ISSUING-CA",
            new CertificateTemplateSpec("AcmeWebServer"));

    [Fact]
    public async Task Deactivates_a_pending_Authorization_and_its_Order_and_queued_Challenge_with_it()
    {
        using AcmeServerHarness harness = Harness();
        using AcmeTestClient client = new(harness);
        await client.RegisterAsync(TestContext.Current.CancellationToken);
        AcmeChallenge queued = await client.StartHttpChallengeAsync(DnsName, TestContext.Current.CancellationToken);
        client.PublishHttpResponse(harness, DnsName, queued);

        AcmeResponse deactivated = await client.PostAsync(queued.AuthorizationUrl!, DeactivatePayload, TestContext.Current.CancellationToken);
        await harness.RunBackgroundCycleAsync(TestContext.Current.CancellationToken);
        AcmeResponse order = await client.PostAsync(queued.OrderUrl!, "", TestContext.Current.CancellationToken);
        AcmeResponse challenge = await client.PostAsync(queued.Url, "", TestContext.Current.CancellationToken);

        Assert.Equal(HttpStatusCode.OK, deactivated.StatusCode);
        Assert.StartsWith("""{"identifier":{"type":"dns","value":"www.example.test"},"status":"deactivated","expires":""", deactivated.Body);
        Assert.Empty(harness.OutboundHttpProbe.Requests);
        Assert.StartsWith("""{"status":"invalid",""", order.Body);
        Assert.Contains(
            """
            "error":{"type":"urn:ietf:params:acme:error:unauthorized","detail":"The Authorization was deactivated before this Challenge was attempted."}
            """,
            challenge.Body);
    }

    [Fact]
    public async Task A_deactivated_valid_Authorization_is_not_reused()
    {
        using AcmeServerHarness harness = Harness();
        using AcmeTestClient client = new(harness);
        await client.RegisterAsync(TestContext.Current.CancellationToken);
        AcmeChallenge proven = await client.ProveControlOverHttpAsync(harness, DnsName, TestContext.Current.CancellationToken);

        AcmeResponse deactivated = await client.PostAsync(proven.AuthorizationUrl!, DeactivatePayload, TestContext.Current.CancellationToken);
        AcmeResponse repeat = await client.NewOrderAsync(OrderPayload, TestContext.Current.CancellationToken);

        Assert.Contains("\"status\":\"deactivated\",\"expires\"", deactivated.Body);
        Assert.StartsWith("""{"status":"pending",""", repeat.Body);
        Assert.DoesNotContain(proven.AuthorizationUrl!, repeat.Body);
    }

    [Theory]
    [InlineData("valid")]
    [InlineData("")]
    [InlineData("Deactivated")]
    public async Task Refuses_any_other_status_and_changes_nothing(string status)
    {
        using AcmeServerHarness harness = Harness();
        using AcmeTestClient client = new(harness);
        await client.RegisterAsync(TestContext.Current.CancellationToken);
        AcmeResponse order = await client.NewOrderAsync(OrderPayload, TestContext.Current.CancellationToken);
        string authorizationUrl = RawJson.Strings(order.Body, "authorizations").Single();

        AcmeResponse refused = await client.PostAsync(
            authorizationUrl,
            $$"""{"status":"{{status}}"}""",
            TestContext.Current.CancellationToken);
        AcmeResponse unchanged = await client.PostAsync(authorizationUrl, "", TestContext.Current.CancellationToken);

        Assert.Equal(HttpStatusCode.BadRequest, refused.StatusCode);
        Assert.Equal(
            $$"""{"type":"urn:ietf:params:acme:error:malformed","detail":"The only status a client may set on an Authorization is 'deactivated', not '{{status}}'.","status":400}""",
            refused.Body);
        Assert.Contains("\"status\":\"pending\",\"expires\"", unchanged.Body);
    }

    [Fact]
    public async Task A_payload_without_a_status_returns_the_Authorization_as_it_is()
    {
        using AcmeServerHarness harness = Harness();
        using AcmeTestClient client = new(harness);
        await client.RegisterAsync(TestContext.Current.CancellationToken);
        AcmeResponse order = await client.NewOrderAsync(OrderPayload, TestContext.Current.CancellationToken);
        string authorizationUrl = RawJson.Strings(order.Body, "authorizations").Single();

        AcmeResponse read = await client.PostAsync(authorizationUrl, "", TestContext.Current.CancellationToken);
        AcmeResponse empty = await client.PostAsync(authorizationUrl, "{}", TestContext.Current.CancellationToken);

        Assert.Equal(HttpStatusCode.OK, empty.StatusCode);
        Assert.Equal(read.Body, empty.Body);
    }

    [Fact]
    public async Task Refuses_a_payload_that_is_not_an_update_object()
    {
        using AcmeServerHarness harness = Harness();
        using AcmeTestClient client = new(harness);
        await client.RegisterAsync(TestContext.Current.CancellationToken);
        AcmeResponse order = await client.NewOrderAsync(OrderPayload, TestContext.Current.CancellationToken);
        string authorizationUrl = RawJson.Strings(order.Body, "authorizations").Single();

        AcmeResponse refused = await client.PostAsync(authorizationUrl, "[1]", TestContext.Current.CancellationToken);

        Assert.Equal(HttpStatusCode.BadRequest, refused.StatusCode);
        Assert.Equal(
            """{"type":"urn:ietf:params:acme:error:malformed","detail":"The request payload is not the JSON object this resource takes.","status":400}""",
            refused.Body);
    }

    [Fact]
    public async Task Only_a_pending_or_valid_Authorization_can_be_deactivated()
    {
        using AcmeServerHarness harness = Harness();
        using AcmeTestClient client = new(harness);
        await client.RegisterAsync(TestContext.Current.CancellationToken);
        AcmeResponse order = await client.NewOrderAsync(OrderPayload, TestContext.Current.CancellationToken);
        string authorizationUrl = RawJson.Strings(order.Body, "authorizations").Single();
        await client.PostAsync(authorizationUrl, DeactivatePayload, TestContext.Current.CancellationToken);

        AcmeResponse again = await client.PostAsync(authorizationUrl, DeactivatePayload, TestContext.Current.CancellationToken);
        harness.Clock.Advance(TimeSpan.FromHours(2));
        AcmeResponse expired = await client.PostAsync(authorizationUrl, "", TestContext.Current.CancellationToken);

        Assert.Equal(HttpStatusCode.BadRequest, again.StatusCode);
        Assert.Equal(
            """{"type":"urn:ietf:params:acme:error:malformed","detail":"The Authorization is deactivated; only a pending or valid Authorization can be deactivated.","status":400}""",
            again.Body);
        Assert.Contains("\"status\":\"deactivated\",\"expires\"", expired.Body);
    }

    [Fact]
    public async Task An_expired_Authorization_cannot_be_deactivated()
    {
        using AcmeServerHarness harness = Harness();
        using AcmeTestClient client = new(harness);
        await client.RegisterAsync(TestContext.Current.CancellationToken);
        AcmeResponse order = await client.NewOrderAsync(OrderPayload, TestContext.Current.CancellationToken);
        string authorizationUrl = RawJson.Strings(order.Body, "authorizations").Single();

        harness.Clock.Advance(TimeSpan.FromHours(2));
        AcmeResponse refused = await client.PostAsync(authorizationUrl, DeactivatePayload, TestContext.Current.CancellationToken);

        Assert.Equal(HttpStatusCode.BadRequest, refused.StatusCode);
        Assert.Equal(
            """{"type":"urn:ietf:params:acme:error:malformed","detail":"The Authorization is expired; only a pending or valid Authorization can be deactivated.","status":400}""",
            refused.Body);
    }

    [Fact]
    public async Task Another_Accounts_Authorization_cannot_be_deactivated()
    {
        using AcmeServerHarness harness = Harness();
        using AcmeTestClient alice = new(harness);
        using AcmeTestClient bob = new(harness);
        await alice.RegisterAsync(TestContext.Current.CancellationToken);
        await bob.RegisterAsync(TestContext.Current.CancellationToken);
        AcmeResponse order = await alice.NewOrderAsync(OrderPayload, TestContext.Current.CancellationToken);
        string authorizationUrl = RawJson.Strings(order.Body, "authorizations").Single();

        AcmeResponse refused = await bob.PostAsync(authorizationUrl, DeactivatePayload, TestContext.Current.CancellationToken);
        AcmeResponse unchanged = await alice.PostAsync(authorizationUrl, "", TestContext.Current.CancellationToken);

        Assert.Equal(HttpStatusCode.Forbidden, refused.StatusCode);
        Assert.Contains("\"status\":\"pending\",\"expires\"", unchanged.Body);
    }

    [Fact]
    public async Task A_deactivation_that_loses_a_race_to_a_Validation_is_applied_again_and_the_Authorization_is_not_reused()
    {
        // The Validation engine settles the Authorization valid after the request loaded it and
        // before it saved the deactivation, the way it would on another node (ADR 0005).
        WrittenMeanwhile meanwhile = new((authorization, now) =>
            authorization.RecordAttempt(authorization.Challenges[0], null, now, []));
        using AcmeServerHarness harness = Harness().WithDatabaseInterceptor(meanwhile);
        meanwhile.Harness = harness;
        using AcmeTestClient client = new(harness);
        await client.RegisterAsync(TestContext.Current.CancellationToken);
        AcmeChallenge queued = await client.StartHttpChallengeAsync(DnsName, TestContext.Current.CancellationToken);
        meanwhile.Armed = true;

        AcmeResponse deactivated = await client.PostAsync(queued.AuthorizationUrl!, DeactivatePayload, TestContext.Current.CancellationToken);
        string stored = await client.Http.GetStringAsync(queued.AuthorizationUrl, TestContext.Current.CancellationToken);
        AcmeResponse repeat = await client.NewOrderAsync(OrderPayload, TestContext.Current.CancellationToken);

        Assert.True(meanwhile.Written);
        Assert.Equal(HttpStatusCode.OK, deactivated.StatusCode);
        Assert.Contains("\"status\":\"deactivated\",\"expires\"", deactivated.Body);
        Assert.Contains("\"status\":\"deactivated\",\"expires\"", stored);
        Assert.StartsWith("""{"status":"pending",""", repeat.Body);
        Assert.DoesNotContain(queued.AuthorizationUrl!, repeat.Body);
    }

    [Fact]
    public async Task A_deactivation_that_loses_a_race_to_another_deactivation_answers_with_the_deactivated_Authorization()
    {
        WrittenMeanwhile meanwhile = new((authorization, _) => authorization.Deactivate());
        using AcmeServerHarness harness = Harness().WithDatabaseInterceptor(meanwhile);
        meanwhile.Harness = harness;
        using AcmeTestClient client = new(harness);
        await client.RegisterAsync(TestContext.Current.CancellationToken);
        AcmeChallenge proven = await client.ProveControlOverHttpAsync(harness, DnsName, TestContext.Current.CancellationToken);
        meanwhile.Armed = true;

        AcmeResponse deactivated = await client.PostAsync(proven.AuthorizationUrl!, DeactivatePayload, TestContext.Current.CancellationToken);
        string stored = await client.Http.GetStringAsync(proven.AuthorizationUrl, TestContext.Current.CancellationToken);

        Assert.True(meanwhile.Written);
        Assert.Equal(HttpStatusCode.OK, deactivated.StatusCode);
        Assert.Contains("\"status\":\"deactivated\",\"expires\"", deactivated.Body);
        Assert.Contains("\"status\":\"deactivated\",\"expires\"", stored);
    }

    [Fact]
    public async Task A_deactivation_that_loses_a_race_to_a_failed_Validation_is_refused()
    {
        // The other writer left nothing to give up: the client is told so, not answered 200.
        WrittenMeanwhile meanwhile = new((authorization, _) => authorization.Status = AuthorizationStatus.Invalid);
        using AcmeServerHarness harness = Harness().WithDatabaseInterceptor(meanwhile);
        meanwhile.Harness = harness;
        using AcmeTestClient client = new(harness);
        await client.RegisterAsync(TestContext.Current.CancellationToken);
        AcmeChallenge queued = await client.StartHttpChallengeAsync(DnsName, TestContext.Current.CancellationToken);
        meanwhile.Armed = true;

        AcmeResponse refused = await client.PostAsync(queued.AuthorizationUrl!, DeactivatePayload, TestContext.Current.CancellationToken);
        string stored = await client.Http.GetStringAsync(queued.AuthorizationUrl, TestContext.Current.CancellationToken);

        Assert.True(meanwhile.Written);
        Assert.Equal(HttpStatusCode.BadRequest, refused.StatusCode);
        Assert.Equal(
            """{"type":"urn:ietf:params:acme:error:malformed","detail":"The Authorization is invalid; only a pending or valid Authorization can be deactivated.","status":400}""",
            refused.Body);
        Assert.Contains("\"status\":\"invalid\",\"expires\"", stored);
    }

    /// <summary>
    /// Once armed, changes the Authorization being deactivated from a scope of its own just before
    /// the request saves it, the way another writer would between the request's load and its save.
    /// </summary>
    private sealed class WrittenMeanwhile(Action<Authorization, DateTime> write) : SaveChangesInterceptor
    {
        public AcmeServerHarness? Harness { get; set; }

        public bool Armed { get; set; }

        public bool Written { get; private set; }

        public override async ValueTask<InterceptionResult<int>> SavingChangesAsync(
            DbContextEventData eventData,
            InterceptionResult<int> result,
            CancellationToken cancellationToken = default)
        {
            Authorization? deactivating = eventData.Context!.ChangeTracker.Entries<Authorization>()
                .Where(entry => entry.State == EntityState.Modified && entry.Entity.Status == AuthorizationStatus.Deactivated)
                .Select(entry => entry.Entity)
                .FirstOrDefault();

            if (Armed && deactivating is not null)
            {
                Armed = false;
                await using AsyncServiceScope scope = Harness!.Services.CreateAsyncScope();
                AuthorizationStore theirStore = scope.ServiceProvider.GetRequiredService<AuthorizationStore>();
                Authorization theirs = (await theirStore.FindByIdAsync(deactivating.Id, cancellationToken))!;
                write(theirs, Harness.Clock.GetUtcNow().UtcDateTime);
                Assert.True(await theirStore.TrySaveAsync(cancellationToken));
                Written = true;
            }

            return result;
        }
    }
}
