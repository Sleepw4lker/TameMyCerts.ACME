using System.Net;
using TameMyCerts.Acme.Server.Tests.Harness;

namespace TameMyCerts.Acme.Server.Tests.Endpoints;

/// <summary>
/// The order, authorization and challenge resources: who may read them, what a plain GET gets,
/// and what an unknown URL answers.
/// </summary>
public sealed class OrderResourcesTests
{
    private const string OrderPayload = """{"identifiers":[{"type":"dns","value":"www.example.test"}]}""";

    private static AcmeServerHarness Harness() =>
        new AcmeServerHarness().WithCertificationAuthority(
            "CONTOSO-ISSUING-CA",
            new CertificateTemplateSpec("AcmeWebServer"));

    private static async Task<(AcmeResponse Order, string AuthorizationUrl, AcmeChallenge Challenge)> PlaceAsync(
        AcmeTestClient client,
        CancellationToken cancellationToken)
    {
        AcmeResponse order = await client.NewOrderAsync(OrderPayload, cancellationToken);
        string authorizationUrl = RawJson.Strings(order.Body, "authorizations").Single();
        AcmeResponse authorization = await client.PostAsync(authorizationUrl, "", cancellationToken);

        return (order, authorizationUrl, AcmeTestClient.ChallengeOf(authorization.Body, "http-01"));
    }

    [Fact]
    public async Task A_POST_as_GET_to_the_Location_returns_the_order_object()
    {
        using AcmeServerHarness harness = Harness();
        using AcmeTestClient client = new(harness);
        await client.RegisterAsync(TestContext.Current.CancellationToken);
        (AcmeResponse order, _, _) = await PlaceAsync(client, TestContext.Current.CancellationToken);

        AcmeResponse response = await client.PostAsync(order.Location!, "", TestContext.Current.CancellationToken);

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        Assert.Equal("application/json", response.ContentType);
        Assert.Equal(order.Body, response.Body);
    }

    [Fact]
    public async Task A_plain_GET_is_tolerated_on_all_three_resources_matching_Boulder()
    {
        // Boulder has always answered a plain GET on order, authorization and challenge URLs, and
        // clients exist that fetch them so. The URLs are unguessable.
        using AcmeServerHarness harness = Harness();
        using AcmeTestClient client = new(harness);
        await client.RegisterAsync(TestContext.Current.CancellationToken);
        (AcmeResponse order, string authorizationUrl, AcmeChallenge challenge) =
            await PlaceAsync(client, TestContext.Current.CancellationToken);
        AcmeResponse authorization = await client.PostAsync(authorizationUrl, "", TestContext.Current.CancellationToken);
        AcmeResponse posted = await client.PostAsync(challenge.Url, "", TestContext.Current.CancellationToken);

        HttpResponseMessage gotOrder = await client.Http.GetAsync(order.Location, TestContext.Current.CancellationToken);
        HttpResponseMessage gotAuthorization = await client.Http.GetAsync(authorizationUrl, TestContext.Current.CancellationToken);
        HttpResponseMessage gotChallenge = await client.Http.GetAsync(challenge.Url, TestContext.Current.CancellationToken);

        Assert.Equal(order.Body, await gotOrder.Content.ReadAsStringAsync(TestContext.Current.CancellationToken));
        Assert.Equal(authorization.Body, await gotAuthorization.Content.ReadAsStringAsync(TestContext.Current.CancellationToken));
        Assert.Equal(posted.Body, await gotChallenge.Content.ReadAsStringAsync(TestContext.Current.CancellationToken));
        Assert.Equal(posted.Links, gotChallenge.Headers.GetValues("Link"));
    }

    [Theory]
    [InlineData("order", "Order")]
    [InlineData("authz", "Authorization")]
    [InlineData("chall", "Challenge")]
    public async Task An_unknown_resource_is_a_404_problem_document_by_POST_and_by_GET(string path, string resource)
    {
        using AcmeServerHarness harness = Harness();
        using AcmeTestClient client = new(harness);
        await client.RegisterAsync(TestContext.Current.CancellationToken);
        string url = $"{AcmeServerHarness.BaseUrl}/acme/{path}/00000000000000000000000000000000";

        AcmeResponse posted = await client.PostAsync(url, "", TestContext.Current.CancellationToken);
        HttpResponseMessage got = await client.Http.GetAsync(url, TestContext.Current.CancellationToken);

        Assert.Equal(HttpStatusCode.NotFound, posted.StatusCode);
        Assert.Equal(HttpStatusCode.NotFound, got.StatusCode);
        Assert.Equal(
            $$"""{"type":"https://docs.tamemycerts.com/acme-server/problems/resourceNotFound","detail":"There is no {{resource}} at '{{url}}'.","status":404}""",
            posted.Body);
        Assert.Equal(posted.Body, await got.Content.ReadAsStringAsync(TestContext.Current.CancellationToken));
    }

    [Fact]
    public async Task Another_Account_may_not_read_or_attempt_the_resources_of_an_Order_it_did_not_place()
    {
        using AcmeServerHarness harness = Harness();
        using AcmeTestClient alice = new(harness);
        using AcmeTestClient bob = new(harness);
        await alice.RegisterAsync(TestContext.Current.CancellationToken);
        await bob.RegisterAsync(TestContext.Current.CancellationToken);
        (AcmeResponse order, string authorizationUrl, AcmeChallenge challenge) =
            await PlaceAsync(alice, TestContext.Current.CancellationToken);

        AcmeResponse orderRefused = await bob.PostAsync(order.Location!, "", TestContext.Current.CancellationToken);
        AcmeResponse authorizationRefused = await bob.PostAsync(authorizationUrl, "", TestContext.Current.CancellationToken);
        AcmeResponse challengeRefused = await bob.PostAsync(challenge.Url, "{}", TestContext.Current.CancellationToken);
        AcmeResponse untouched = await alice.PostAsync(challenge.Url, "", TestContext.Current.CancellationToken);

        Assert.Equal(HttpStatusCode.Forbidden, orderRefused.StatusCode);
        Assert.Equal(
            """{"type":"urn:ietf:params:acme:error:unauthorized","detail":"This Order belongs to another Account.","status":403}""",
            orderRefused.Body);
        Assert.Equal(
            """{"type":"urn:ietf:params:acme:error:unauthorized","detail":"This Authorization belongs to another Account.","status":403}""",
            authorizationRefused.Body);
        Assert.Equal(
            """{"type":"urn:ietf:params:acme:error:unauthorized","detail":"This Challenge belongs to another Account.","status":403}""",
            challengeRefused.Body);
        Assert.Contains("\"status\":\"pending\"", untouched.Body);
    }

    [Fact]
    public async Task A_request_that_fails_JWS_verification_is_refused_before_any_resource_is_touched()
    {
        using AcmeServerHarness harness = Harness();
        using AcmeTestClient client = new(harness);
        await client.RegisterAsync(TestContext.Current.CancellationToken);
        (AcmeResponse order, string authorizationUrl, AcmeChallenge challenge) =
            await PlaceAsync(client, TestContext.Current.CancellationToken);

        foreach (string url in new[] { order.Location!, authorizationUrl, challenge.Url })
        {
            AcmeResponse response = await client.PostAsync(
                url,
                "",
                TestContext.Current.CancellationToken,
                request => request.Nonce = "00000000000000000000000000000000");

            Assert.Equal(HttpStatusCode.BadRequest, response.StatusCode);
            Assert.Contains("\"type\":\"urn:ietf:params:acme:error:badNonce\"", response.Body);
        }
    }

    [Fact]
    public async Task A_POST_as_GET_to_a_Challenge_reads_it_and_starts_nothing()
    {
        // Clients poll a Challenge with an empty payload; the request that asks for an attempt
        // carries {} (RFC 8555 §7.5.1). Reading must not be the same as asking.
        using AcmeServerHarness harness = Harness();
        using AcmeTestClient client = new(harness);
        await client.RegisterAsync(TestContext.Current.CancellationToken);
        (_, _, AcmeChallenge challenge) = await PlaceAsync(client, TestContext.Current.CancellationToken);

        AcmeResponse read = await client.PostAsync(challenge.Url, "", TestContext.Current.CancellationToken);
        await harness.RunBackgroundCycleAsync(TestContext.Current.CancellationToken);

        Assert.Contains("\"status\":\"pending\"", read.Body);
        Assert.Empty(harness.OutboundHttpProbe.Requests);
    }

    [Theory]
    [InlineData("not json")]
    [InlineData("[1]")]
    [InlineData("null")]
    public async Task A_payload_that_is_not_a_JSON_object_asks_for_nothing_and_is_refused(string payload)
    {
        using AcmeServerHarness harness = Harness();
        using AcmeTestClient client = new(harness);
        await client.RegisterAsync(TestContext.Current.CancellationToken);
        (_, _, AcmeChallenge challenge) = await PlaceAsync(client, TestContext.Current.CancellationToken);

        AcmeResponse refused = await client.PostAsync(challenge.Url, payload, TestContext.Current.CancellationToken);
        AcmeResponse read = await client.PostAsync(challenge.Url, "", TestContext.Current.CancellationToken);

        Assert.Equal(HttpStatusCode.BadRequest, refused.StatusCode);
        Assert.Equal(
            """{"type":"urn:ietf:params:acme:error:malformed","detail":"The request payload is not the JSON object this resource takes.","status":400}""",
            refused.Body);
        Assert.Contains("\"status\":\"pending\"", read.Body);
    }

    [Fact]
    public async Task Asking_for_a_Challenge_to_be_attempted_again_changes_nothing()
    {
        // A client that timed out waiting for the first POST simply sends it again. It sees the
        // same processing Challenge, and the Validation engine attempts it once.
        using AcmeServerHarness harness = Harness();
        using AcmeTestClient client = new(harness);
        await client.RegisterAsync(TestContext.Current.CancellationToken);
        (_, _, AcmeChallenge challenge) = await PlaceAsync(client, TestContext.Current.CancellationToken);

        AcmeResponse first = await client.PostAsync(challenge.Url, "{}", TestContext.Current.CancellationToken);
        AcmeResponse second = await client.PostAsync(challenge.Url, "{}", TestContext.Current.CancellationToken);
        await harness.RunBackgroundCycleAsync(TestContext.Current.CancellationToken);

        Assert.Equal(first.Body, second.Body);
        Assert.Contains("\"status\":\"processing\"", second.Body);
        Assert.Single(harness.OutboundHttpProbe.Requests);
    }
}
