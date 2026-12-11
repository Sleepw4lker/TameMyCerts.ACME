using System.Net;
using System.Security.Cryptography;
using TameMyCerts.Acme.Server.Tests.Harness;

namespace TameMyCerts.Acme.Server.Tests.Endpoints;

/// <summary>
/// The limit on failed Validations, counted against the Account and the canonical Identifier
/// together and asked at newOrder for every Identifier (ADR 0049): a client looping on a host that
/// cannot be validated is stopped after a few failures, instead of making the Validation engine
/// connect to it again and again and leaving invalid Orders behind each time. What counts is an
/// Authorization that Validation made invalid, and the deactivation of a pending one that has
/// already failed an attempt; a client cleaning up an Authorization it never had attempted spends
/// nothing.
/// </summary>
public sealed class FailedValidationLimitTests
{
    private const string DnsName = "www.example.test";
    private const string DeactivatePayload = """{"status":"deactivated"}""";

    /// <summary>
    /// No retries, so that the first failed attempt fails its Authorization, unless the test asks
    /// for a schedule.
    /// </summary>
    private static AcmeServerHarness Harness(string retryDelays = "") =>
        new AcmeServerHarness()
            .WithCertificationAuthority("CONTOSO-ISSUING-CA", new CertificateTemplateSpec("AcmeWebServer"))
            .WithList("Acme:Validation:RetryDelays", retryDelays.Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries));

    private static Task<AcmeResponse> OrderAsync(AcmeTestClient client, params string[] dnsNames) =>
        client.NewOrderAsync(
            $$"""{"identifiers":[{{string.Join(",", dnsNames.Select(name => $$"""{"type":"dns","value":"{{name}}"}"""))}}]}""",
            TestContext.Current.CancellationToken);

    /// <summary>
    /// Places an Order for the name, asks for its http-01 Challenge with nothing published, and
    /// runs the cycle that attempts it: with no retries, the Authorization fails.
    /// </summary>
    private static async Task<AcmeChallenge> FailValidationAsync(AcmeServerHarness harness, AcmeTestClient client, string dnsName)
    {
        AcmeChallenge challenge = await client.StartHttpChallengeAsync(dnsName, TestContext.Current.CancellationToken);
        await harness.RunBackgroundCycleAsync(TestContext.Current.CancellationToken);

        return challenge;
    }

    private static string Refusal(string identifier, int permitLimit, int minutes) =>
        $$"""{"type":"urn:ietf:params:acme:error:rateLimited","detail":"Validation of {{identifier}} has failed for this Account as often as the FailedValidation limit allows ({{permitLimit}} in {{minutes}} minutes); find out why it fails before ordering it again, and retry after {{minutes * 60}} seconds. This limit applies per ACME Server node.","status":429}""";

    [Fact]
    public async Task The_sixth_newOrder_for_an_Identifier_whose_Validation_failed_five_times_in_the_hour_is_refused()
    {
        using AcmeServerHarness harness = Harness();
        using AcmeTestClient client = new(harness);
        await client.RegisterAsync(TestContext.Current.CancellationToken);

        for (int failure = 0; failure < 5; failure++)
        {
            AcmeChallenge failed = await FailValidationAsync(harness, client, DnsName);
            AcmeResponse authorization = await client.PostAsync(failed.AuthorizationUrl!, "", TestContext.Current.CancellationToken);
            Assert.Contains("\"status\":\"invalid\"", authorization.Body, StringComparison.Ordinal);
        }

        AcmeResponse refused = await OrderAsync(client, DnsName);

        Assert.Equal(HttpStatusCode.TooManyRequests, refused.StatusCode);
        Assert.Equal("application/problem+json", refused.ContentType);
        Assert.Equal(Refusal("dns:www.example.test", 5, 60), refused.Body);
        Assert.Equal("3600", refused.Header("Retry-After"));
        Assert.NotNull(refused.ReplayNonce);
    }

    [Fact]
    public async Task Another_Identifier_of_the_same_Account_and_the_same_Identifier_of_another_Account_are_not_refused()
    {
        using AcmeServerHarness harness = Harness().WithSetting("Acme:RateLimiting:FailedValidation:PermitLimit", "1");
        using AcmeTestClient client = new(harness);
        using AcmeTestClient other = new(harness);
        await client.RegisterAsync(TestContext.Current.CancellationToken);
        await other.RegisterAsync(TestContext.Current.CancellationToken);
        await FailValidationAsync(harness, client, DnsName);

        AcmeResponse sameIdentifier = await OrderAsync(client, DnsName);
        AcmeResponse anotherIdentifier = await OrderAsync(client, "mail.example.test");
        AcmeResponse anotherAccount = await OrderAsync(other, DnsName);

        Assert.Equal(HttpStatusCode.TooManyRequests, sameIdentifier.StatusCode);
        Assert.Equal(HttpStatusCode.Created, anotherIdentifier.StatusCode);
        Assert.Equal(HttpStatusCode.Created, anotherAccount.StatusCode);
    }

    [Fact]
    public async Task An_Order_is_refused_when_any_one_of_its_Identifiers_is_over_the_limit_and_names_that_one()
    {
        using AcmeServerHarness harness = Harness().WithSetting("Acme:RateLimiting:FailedValidation:PermitLimit", "1");
        using AcmeTestClient client = new(harness);
        await client.RegisterAsync(TestContext.Current.CancellationToken);
        await FailValidationAsync(harness, client, DnsName);

        AcmeResponse refused = await OrderAsync(client, "mail.example.test", DnsName);

        Assert.Equal(HttpStatusCode.TooManyRequests, refused.StatusCode);
        Assert.Equal(Refusal("dns:www.example.test", 1, 60), refused.Body);
    }

    [Fact]
    public async Task A_failed_attempt_that_will_be_retried_is_not_counted()
    {
        using AcmeServerHarness harness = Harness("00:00:10").WithSetting("Acme:RateLimiting:FailedValidation:PermitLimit", "1");
        using AcmeTestClient client = new(harness);
        await client.RegisterAsync(TestContext.Current.CancellationToken);
        AcmeChallenge retried = await FailValidationAsync(harness, client, DnsName);

        // The Authorization is still pending and its Order with it, so the same request is
        // answered with that Order; another Order naming the Identifier is not refused either.
        AcmeResponse placed = await OrderAsync(client, DnsName, "mail.example.test");

        Assert.Single(harness.OutboundHttpProbe.Requests);
        Assert.Equal(HttpStatusCode.Created, placed.StatusCode);
        Assert.NotEqual(retried.OrderUrl, placed.Location);
    }

    [Fact]
    public async Task Deactivating_a_pending_Authorization_that_has_failed_an_attempt_counts_as_a_failed_Validation()
    {
        using AcmeServerHarness harness = Harness("00:00:10").WithSetting("Acme:RateLimiting:FailedValidation:PermitLimit", "1");
        using AcmeTestClient client = new(harness);
        await client.RegisterAsync(TestContext.Current.CancellationToken);
        AcmeChallenge retried = await FailValidationAsync(harness, client, DnsName);

        AcmeResponse deactivated = await client.PostAsync(retried.AuthorizationUrl!, DeactivatePayload, TestContext.Current.CancellationToken);
        AcmeResponse refused = await OrderAsync(client, DnsName);

        Assert.Equal(HttpStatusCode.OK, deactivated.StatusCode);
        Assert.Equal(HttpStatusCode.TooManyRequests, refused.StatusCode);
        Assert.Equal(Refusal("dns:www.example.test", 1, 60), refused.Body);
    }

    [Fact]
    public async Task Deactivating_a_pending_Authorization_that_was_never_attempted_counts_nothing()
    {
        using AcmeServerHarness harness = Harness().WithSetting("Acme:RateLimiting:FailedValidation:PermitLimit", "1");
        using AcmeTestClient client = new(harness);
        await client.RegisterAsync(TestContext.Current.CancellationToken);

        for (int cleanUp = 0; cleanUp < 3; cleanUp++)
        {
            AcmeResponse order = await OrderAsync(client, DnsName);
            string authorizationUrl = RawJson.Strings(order.Body, "authorizations").Single();
            AcmeResponse deactivated = await client.PostAsync(authorizationUrl, DeactivatePayload, TestContext.Current.CancellationToken);
            Assert.Equal(HttpStatusCode.OK, deactivated.StatusCode);
        }

        AcmeResponse placed = await OrderAsync(client, DnsName);

        Assert.Equal(HttpStatusCode.Created, placed.StatusCode);
    }

    [Fact]
    public async Task Deactivating_a_valid_Authorization_counts_nothing_even_when_an_attempt_had_failed_before()
    {
        using AcmeServerHarness harness = Harness("00:00:10").WithSetting("Acme:RateLimiting:FailedValidation:PermitLimit", "1");
        using AcmeTestClient client = new(harness);
        await client.RegisterAsync(TestContext.Current.CancellationToken);
        AcmeChallenge retried = await FailValidationAsync(harness, client, DnsName);
        client.PublishHttpResponse(harness, DnsName, retried);
        harness.Clock.Advance(TimeSpan.FromSeconds(10));
        await harness.RunBackgroundCycleAsync(TestContext.Current.CancellationToken);

        AcmeResponse deactivated = await client.PostAsync(retried.AuthorizationUrl!, DeactivatePayload, TestContext.Current.CancellationToken);
        AcmeResponse placed = await OrderAsync(client, DnsName);

        Assert.Equal(HttpStatusCode.OK, deactivated.StatusCode);
        Assert.Equal(HttpStatusCode.Created, placed.StatusCode);
    }

    [Fact]
    public async Task A_renewal_of_a_certificate_the_Account_holds_is_not_exempt()
    {
        // The Renewal Exemption releases a renewal from the newOrder limits, which count Orders;
        // this one counts an Identifier that keeps failing, and it fails whether or not the Order
        // renews something.
        using AcmeServerHarness harness = Harness().WithSetting("Acme:RateLimiting:FailedValidation:PermitLimit", "1");
        using AcmeTestClient client = new(harness);
        using ECDsa key = CertificateSigningRequests.NewKey();
        await client.RegisterAsync(TestContext.Current.CancellationToken);
        AcmeResponse issuing = await client.MakeReadyAsync(harness, TestContext.Current.CancellationToken, ("dns", DnsName));
        AcmeResponse finalized = await client.FinalizeAsync(
            issuing,
            CertificateSigningRequests.WithoutSubject(key, DnsName),
            TestContext.Current.CancellationToken);
        Assert.Equal(HttpStatusCode.OK, finalized.StatusCode);

        // Given up, so that the next Order for the name needs a new Authorization rather than
        // reusing this one. That Order names a second Identifier, so that it does not take the
        // certificate's Renewal Exemption itself; the Validation of the first one fails.
        string proven = RawJson.Strings(issuing.Body, "authorizations").Single();
        await client.PostAsync(proven, DeactivatePayload, TestContext.Current.CancellationToken);
        AcmeResponse failing = await OrderAsync(client, DnsName, "mail.example.test");
        int index = RawJson.Identifiers(failing.Body).ToList().IndexOf(("dns", DnsName));
        string authorizationUrl = RawJson.Strings(failing.Body, "authorizations")[index];
        AcmeResponse authorization = await client.PostAsync(authorizationUrl, "", TestContext.Current.CancellationToken);
        Assert.Contains(DnsName, authorization.Body, StringComparison.Ordinal);
        await client.PostAsync(AcmeTestClient.ChallengeOf(authorization.Body, "http-01").Url, "{}", TestContext.Current.CancellationToken);
        await harness.RunBackgroundCycleAsync(TestContext.Current.CancellationToken);

        AcmeResponse renewal = await OrderAsync(client, DnsName);

        Assert.Equal(HttpStatusCode.TooManyRequests, renewal.StatusCode);
        Assert.Equal(Refusal("dns:www.example.test", 1, 60), renewal.Body);
    }

    [Fact]
    public async Task The_window_ends_and_the_Identifier_may_be_ordered_again()
    {
        // The window opens with the failure that spends it and runs on the host's clock: refused
        // with the time left a tick before its end, and placed at the end itself.
        using AcmeServerHarness harness = Harness()
            .WithSetting("Acme:RateLimiting:FailedValidation:PermitLimit", "1")
            .WithSetting("Acme:RateLimiting:FailedValidation:Window", "00:10:00");
        using AcmeTestClient client = new(harness);
        await client.RegisterAsync(TestContext.Current.CancellationToken);
        await FailValidationAsync(harness, client, DnsName);
        harness.Clock.Advance(TimeSpan.FromMinutes(4));
        AcmeResponse refused = await OrderAsync(client, DnsName);
        harness.Clock.Advance(TimeSpan.FromMinutes(6) - TimeSpan.FromTicks(1));
        AcmeResponse lastTick = await OrderAsync(client, DnsName);
        harness.Clock.Advance(TimeSpan.FromTicks(1));

        AcmeResponse placed = await OrderAsync(client, DnsName);

        Assert.Equal(HttpStatusCode.TooManyRequests, refused.StatusCode);
        Assert.Equal("360", refused.Header("Retry-After"));
        Assert.Contains("retry after 360 seconds", refused.Body, StringComparison.Ordinal);
        Assert.Equal(HttpStatusCode.TooManyRequests, lastTick.StatusCode);
        Assert.Equal("1", lastTick.Header("Retry-After"));
        Assert.Equal(HttpStatusCode.Created, placed.StatusCode);
    }

    [Fact]
    public async Task Switching_rate_limiting_off_switches_this_limit_off_too()
    {
        using AcmeServerHarness harness = Harness()
            .WithSetting("Acme:RateLimiting:Enabled", "false")
            .WithSetting("Acme:RateLimiting:FailedValidation:PermitLimit", "1");
        using AcmeTestClient client = new(harness);
        await client.RegisterAsync(TestContext.Current.CancellationToken);
        await FailValidationAsync(harness, client, DnsName);
        await FailValidationAsync(harness, client, DnsName);

        AcmeResponse placed = await OrderAsync(client, DnsName);

        Assert.Equal(HttpStatusCode.Created, placed.StatusCode);
    }
}
