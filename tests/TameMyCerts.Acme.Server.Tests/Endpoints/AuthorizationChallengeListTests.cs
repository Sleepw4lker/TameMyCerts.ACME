using System.Net;
using TameMyCerts.Acme.Server.Tests.Harness;

namespace TameMyCerts.Acme.Server.Tests.Endpoints;

/// <summary>
/// RFC 8555 §7.1.4: a pending Authorization lists the Challenges the client can fulfil; a valid
/// or invalid one lists the Challenge that was attempted, as Boulder does. A deactivated or
/// expired one may have no attempted Challenge, so it keeps listing the whole offer. Every
/// Challenge stays readable at its own URL in every state.
/// </summary>
public sealed class AuthorizationChallengeListTests
{
    private const string DnsName = "www.example.test";
    private static readonly string[] s_wholeOffer = ["dns-01", "http-01", "tls-alpn-01"];

    private static AcmeServerHarness Harness(string? retryDelays = null)
    {
        AcmeServerHarness harness = new AcmeServerHarness().WithCertificationAuthority(
            "CONTOSO-ISSUING-CA",
            new CertificateTemplateSpec("AcmeWebServer"));

        return retryDelays is null ? harness : harness.WithList("Acme:Validation:RetryDelays", retryDelays.Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries));
    }

    private static async Task<(AcmeChallenge Http, IReadOnlyList<string> Urls)> PlaceAsync(AcmeTestClient client)
    {
        AcmeResponse order = await client.NewOrderAsync(
            """{"identifiers":[{"type":"dns","value":"www.example.test"}]}""",
            TestContext.Current.CancellationToken);
        string authorizationUrl = RawJson.Strings(order.Body, "authorizations").Single();
        AcmeResponse authorization = await client.PostAsync(authorizationUrl, "", TestContext.Current.CancellationToken);
        AcmeChallenge http = AcmeTestClient.ChallengeOf(authorization.Body, "http-01");
        IReadOnlyList<string> urls = [.. s_wholeOffer.Select(type => AcmeTestClient.ChallengeOf(authorization.Body, type).Url)];

        return (http with { OrderUrl = order.Location, AuthorizationUrl = authorizationUrl }, urls);
    }

    private static async Task AssertEveryChallengeReadableAsync(AcmeTestClient client, IReadOnlyList<string> urls, string attemptedUrl, string attemptedStatus)
    {
        foreach (string url in urls)
        {
            AcmeResponse challenge = await client.GetAsync(url, TestContext.Current.CancellationToken);

            Assert.Equal(HttpStatusCode.OK, challenge.StatusCode);
            Assert.Contains(
                $"\"status\":\"{(url == attemptedUrl ? attemptedStatus : "pending")}\"",
                challenge.Body);
        }
    }

    [Fact]
    public async Task A_pending_Authorization_lists_the_whole_offer()
    {
        using AcmeServerHarness harness = Harness();
        using AcmeTestClient client = new(harness);
        await client.RegisterAsync(TestContext.Current.CancellationToken);
        (AcmeChallenge http, _) = await PlaceAsync(client);

        AcmeResponse authorization = await client.PostAsync(http.AuthorizationUrl!, "", TestContext.Current.CancellationToken);

        Assert.Contains("\"status\":\"pending\",\"expires\"", authorization.Body);
        Assert.Equal(s_wholeOffer, AcmeTestClient.ChallengeTypesOf(authorization.Body));
    }

    [Fact]
    public async Task A_valid_Authorization_lists_only_the_Challenge_that_was_validated_and_the_others_stay_readable()
    {
        using AcmeServerHarness harness = Harness();
        using AcmeTestClient client = new(harness);
        await client.RegisterAsync(TestContext.Current.CancellationToken);
        (AcmeChallenge http, IReadOnlyList<string> urls) = await PlaceAsync(client);
        client.PublishHttpResponse(harness, DnsName, http);
        await client.PostAsync(http.Url, "{}", TestContext.Current.CancellationToken);
        await harness.RunBackgroundCycleAsync(TestContext.Current.CancellationToken);

        AcmeResponse authorization = await client.PostAsync(http.AuthorizationUrl!, "", TestContext.Current.CancellationToken);

        Assert.Equal(
            $$"""{"identifier":{"type":"dns","value":"www.example.test"},"status":"valid","expires":"2026-03-08T12:00:00Z","challenges":[{"type":"http-01","url":"{{http.Url}}","status":"valid","token":"{{http.Token}}","validated":"2026-03-01T12:00:00Z"}]}""",
            authorization.Body);
        await AssertEveryChallengeReadableAsync(client, urls, http.Url, "valid");
    }

    [Fact]
    public async Task An_invalid_Authorization_lists_only_the_Challenge_that_failed_and_the_others_stay_readable()
    {
        using AcmeServerHarness harness = Harness("");
        using AcmeTestClient client = new(harness);
        await client.RegisterAsync(TestContext.Current.CancellationToken);
        (AcmeChallenge http, IReadOnlyList<string> urls) = await PlaceAsync(client);
        await client.PostAsync(http.Url, "{}", TestContext.Current.CancellationToken);
        await harness.RunBackgroundCycleAsync(TestContext.Current.CancellationToken);

        AcmeResponse authorization = await client.PostAsync(http.AuthorizationUrl!, "", TestContext.Current.CancellationToken);

        Assert.Contains("\"status\":\"invalid\",\"expires\"", authorization.Body);
        Assert.Equal(["http-01"], AcmeTestClient.ChallengeTypesOf(authorization.Body));
        Assert.Contains("\"error\":{", authorization.Body);
        await AssertEveryChallengeReadableAsync(client, urls, http.Url, "invalid");
    }

    [Fact]
    public async Task A_deactivated_Authorization_lists_the_whole_offer_because_none_may_have_been_attempted()
    {
        using AcmeServerHarness harness = Harness();
        using AcmeTestClient client = new(harness);
        await client.RegisterAsync(TestContext.Current.CancellationToken);
        (AcmeChallenge http, IReadOnlyList<string> urls) = await PlaceAsync(client);

        AcmeResponse deactivated = await client.PostAsync(
            http.AuthorizationUrl!,
            """{"status":"deactivated"}""",
            TestContext.Current.CancellationToken);
        AcmeResponse read = await client.PostAsync(http.AuthorizationUrl!, "", TestContext.Current.CancellationToken);

        Assert.Contains("\"status\":\"deactivated\",\"expires\"", read.Body);
        Assert.Equal(s_wholeOffer, AcmeTestClient.ChallengeTypesOf(deactivated.Body));
        Assert.Equal(s_wholeOffer, AcmeTestClient.ChallengeTypesOf(read.Body));
        await AssertEveryChallengeReadableAsync(client, urls, http.Url, "pending");
    }

    [Fact]
    public async Task A_deactivated_valid_Authorization_lists_the_whole_offer_again()
    {
        using AcmeServerHarness harness = Harness();
        using AcmeTestClient client = new(harness);
        await client.RegisterAsync(TestContext.Current.CancellationToken);
        (AcmeChallenge http, IReadOnlyList<string> urls) = await PlaceAsync(client);
        client.PublishHttpResponse(harness, DnsName, http);
        await client.PostAsync(http.Url, "{}", TestContext.Current.CancellationToken);
        await harness.RunBackgroundCycleAsync(TestContext.Current.CancellationToken);

        AcmeResponse deactivated = await client.PostAsync(
            http.AuthorizationUrl!,
            """{"status":"deactivated"}""",
            TestContext.Current.CancellationToken);

        Assert.Contains("\"status\":\"deactivated\",\"expires\"", deactivated.Body);
        Assert.Equal(s_wholeOffer, AcmeTestClient.ChallengeTypesOf(deactivated.Body));
        await AssertEveryChallengeReadableAsync(client, urls, http.Url, "valid");
    }

    [Fact]
    public async Task An_expired_Authorization_lists_the_whole_offer()
    {
        using AcmeServerHarness harness = Harness();
        using AcmeTestClient client = new(harness);
        await client.RegisterAsync(TestContext.Current.CancellationToken);
        (AcmeChallenge http, IReadOnlyList<string> urls) = await PlaceAsync(client);

        harness.Clock.Advance(TimeSpan.FromHours(3));
        AcmeResponse read = await client.PostAsync(http.AuthorizationUrl!, "", TestContext.Current.CancellationToken);

        Assert.Contains("\"status\":\"expired\",\"expires\"", read.Body);
        Assert.Equal(s_wholeOffer, AcmeTestClient.ChallengeTypesOf(read.Body));
        await AssertEveryChallengeReadableAsync(client, urls, http.Url, "pending");
    }
}
