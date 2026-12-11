using System.Net;
using TameMyCerts.Acme.Domain.BackgroundWork;
using TameMyCerts.Acme.Server.Tests.Harness;
using TameMyCerts.Acme.Validation.Ports;

namespace TameMyCerts.Acme.Server.Tests.Endpoints;

/// <summary>
/// The heart of the system, kept whole: a client places an Order, proves control of a name over
/// HTTP, and watches the Order reach ready. Validation runs in the background cycle, from the
/// database, and the tests drive the cycle explicitly rather than waiting on a timer.
/// </summary>
public sealed class HttpValidationTests
{
    private const string DnsName = "www.example.test";

    private static AcmeServerHarness Harness() =>
        new AcmeServerHarness().WithCertificationAuthority(
            "CONTOSO-ISSUING-CA",
            new CertificateTemplateSpec("AcmeWebServer"));

    [Fact]
    public async Task A_client_proves_control_over_HTTP_and_the_Order_reaches_ready()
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
        AcmeChallenge untouched = AcmeTestClient.ChallengeOf(authorization.Body, "dns-01");
        AcmeChallenge untouchedTls = AcmeTestClient.ChallengeOf(authorization.Body, "tls-alpn-01");
        client.PublishHttpResponse(harness, DnsName, challenge);

        AcmeResponse started = await client.PostAsync(challenge.Url, "{}", TestContext.Current.CancellationToken);
        BackgroundCycleReport cycle = await harness.RunBackgroundCycleAsync(TestContext.Current.CancellationToken);
        AcmeResponse validated = await client.PostAsync(challenge.Url, "", TestContext.Current.CancellationToken);
        AcmeResponse authorized = await client.PostAsync(authorizationUrl, "", TestContext.Current.CancellationToken);
        AcmeResponse ready = await client.PostAsync(order.Location!, "", TestContext.Current.CancellationToken);

        Assert.Equal(HttpStatusCode.OK, started.StatusCode);
        Assert.Equal(
            $$"""{"type":"http-01","url":"{{challenge.Url}}","status":"processing","token":"{{challenge.Token}}"}""",
            started.Body);
        Assert.Contains($"<{authorizationUrl}>;rel=\"up\"", started.Links);
        Assert.True(cycle.Succeeded);
        Assert.Equal(
            $$"""{"type":"http-01","url":"{{challenge.Url}}","status":"valid","token":"{{challenge.Token}}","validated":"2026-03-01T12:00:00Z"}""",
            validated.Body);
        Assert.Equal(
            $$"""{"identifier":{"type":"dns","value":"www.example.test"},"status":"valid","expires":"2026-03-08T12:00:00Z","challenges":[{"type":"http-01","url":"{{challenge.Url}}","status":"valid","token":"{{challenge.Token}}","validated":"2026-03-01T12:00:00Z"}]}""",
            authorized.Body);
        Assert.Contains("\"status\":\"pending\"", (await client.GetAsync(untouched.Url, TestContext.Current.CancellationToken)).Body);
        Assert.Contains("\"status\":\"pending\"", (await client.GetAsync(untouchedTls.Url, TestContext.Current.CancellationToken)).Body);
        Assert.StartsWith("""{"status":"ready","expires":"2026-03-08T12:00:00Z",""", ready.Body);
    }

    [Fact]
    public async Task A_Challenge_is_never_reported_valid_while_its_Authorization_is_still_pending_because_acme_sh_searches_the_whole_body()
    {
        // acme.sh looks for a valid status anywhere in the authorization body and stops polling
        // when it finds one. The Challenge and its Authorization therefore turn valid together, in
        // one save, and a body read at any moment holds either no valid status or two.
        using AcmeServerHarness harness = Harness();
        using AcmeTestClient client = new(harness);
        await client.RegisterAsync(TestContext.Current.CancellationToken);
        AcmeChallenge challenge = await client.StartHttpChallengeAsync(DnsName, TestContext.Current.CancellationToken);

        AcmeResponse beforeTheAttempt = await client.PostAsync(challenge.AuthorizationUrl!, "", TestContext.Current.CancellationToken);
        client.PublishHttpResponse(harness, DnsName, challenge);
        await harness.RunBackgroundCycleAsync(TestContext.Current.CancellationToken);
        AcmeResponse afterTheAttempt = await client.PostAsync(challenge.AuthorizationUrl!, "", TestContext.Current.CancellationToken);

        Assert.DoesNotContain("\"status\":\"valid\"", beforeTheAttempt.Body);
        Assert.StartsWith("""{"identifier":{"type":"dns","value":"www.example.test"},"status":"valid",""", afterTheAttempt.Body);
        Assert.Contains("\"status\":\"valid\",\"token\"", afterTheAttempt.Body);
    }

    [Fact]
    public async Task Before_the_client_asks_the_Authorization_is_pending_and_its_challenge_object_is_flat_because_acme_sh_cannot_parse_a_nested_object()
    {
        // acme.sh's challenge matcher cannot survive a nested object: no validation records, and no
        // empty error member, ever. The token is base64url, which is the one alphabet every
        // client can put in a file name.
        using AcmeServerHarness harness = Harness();
        using AcmeTestClient client = new(harness);
        await client.RegisterAsync(TestContext.Current.CancellationToken);
        AcmeResponse order = await client.NewOrderAsync(
            """{"identifiers":[{"type":"dns","value":"www.example.test"}]}""",
            TestContext.Current.CancellationToken);
        string authorizationUrl = RawJson.Strings(order.Body, "authorizations").Single();

        AcmeResponse authorization = await client.PostAsync(authorizationUrl, "", TestContext.Current.CancellationToken);
        AcmeChallenge challenge = AcmeTestClient.ChallengeOf(authorization.Body, "http-01");
        AcmeChallenge alternative = AcmeTestClient.ChallengeOf(authorization.Body, "dns-01");
        AcmeChallenge alternativeTls = AcmeTestClient.ChallengeOf(authorization.Body, "tls-alpn-01");

        Assert.Equal(HttpStatusCode.OK, authorization.StatusCode);
        Assert.Matches("^[A-Za-z0-9_-]{43}$", challenge.Token);
        Assert.Matches("^https://acme[.]example[.]test/acme/chall/[0-9a-f]{32}$", challenge.Url);
        Assert.Equal(
            $$"""{"identifier":{"type":"dns","value":"www.example.test"},"status":"pending","expires":"2026-03-01T14:00:00Z","challenges":[{"type":"dns-01","url":"{{alternative.Url}}","status":"pending","token":"{{alternative.Token}}"},{"type":"http-01","url":"{{challenge.Url}}","status":"pending","token":"{{challenge.Token}}"},{"type":"tls-alpn-01","url":"{{alternativeTls.Url}}","status":"pending","token":"{{alternativeTls.Token}}"}]}""",
            authorization.Body);
    }

    [Fact]
    public async Task Validation_fetches_on_port_80_and_nothing_else()
    {
        using AcmeServerHarness harness = Harness();
        using AcmeTestClient client = new(harness);
        await client.RegisterAsync(TestContext.Current.CancellationToken);
        AcmeChallenge challenge = await client.StartHttpChallengeAsync(DnsName, TestContext.Current.CancellationToken);

        await harness.RunBackgroundCycleAsync(TestContext.Current.CancellationToken);

        Uri fetched = Assert.Single(harness.OutboundHttpProbe.Requests);
        Assert.Equal("http", fetched.Scheme);
        Assert.Equal(80, fetched.Port);
        Assert.Equal(DnsName, fetched.Host);
        Assert.Equal("/.well-known/acme-challenge/" + challenge.Token, fetched.AbsolutePath);
    }

    [Fact]
    public async Task Validation_survives_a_redirect_to_HTTPS_with_a_certificate_nobody_trusts_yet()
    {
        // A hardened web server redirects everything to HTTPS before it has the certificate this
        // Order is for. Certificate errors are ignored by the transport; the redirect is followed
        // here, and the response is read from where it landed.
        using AcmeServerHarness harness = Harness();
        using AcmeTestClient client = new(harness);
        await client.RegisterAsync(TestContext.Current.CancellationToken);
        AcmeChallenge challenge = await client.StartHttpChallengeAsync(DnsName, TestContext.Current.CancellationToken);
        Uri secure = new($"https://{DnsName}/.well-known/acme-challenge/{challenge.Token}");
        harness.OutboundHttpProbe.Responses[AcmeTestClient.WellKnownUrl(DnsName, challenge)] =
            new OutboundHttpResponse(301, string.Empty, secure.AbsoluteUri);
        harness.OutboundHttpProbe.Responses[secure] =
            new OutboundHttpResponse(200, client.KeyAuthorizationFor(challenge.Token));

        await harness.RunBackgroundCycleAsync(TestContext.Current.CancellationToken);
        AcmeResponse authorization = await client.PostAsync(challenge.AuthorizationUrl!, "", TestContext.Current.CancellationToken);

        Assert.Equal([AcmeTestClient.WellKnownUrl(DnsName, challenge), secure], harness.OutboundHttpProbe.Requests);
        Assert.Contains("\"status\":\"valid\",\"expires\"", authorization.Body);
    }
}
