using System.Buffers.Text;
using System.Net;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using TameMyCerts.Acme.Server.Tests.Harness;

namespace TameMyCerts.Acme.Server.Tests.Endpoints;

/// <summary>
/// RFC 8555 §7.1: the "index" link relation is present on all resources other than the directory
/// and names the directory. Pinned on every resource and on the refusals a client can meet.
/// </summary>
public sealed class IndexLinkTests
{
    private const string DnsName = "www.example.test";
    private const string RevokeCertUrl = AcmeServerHarness.BaseUrl + "/acme/revoke-cert";
    private const string RenewalInformationUrl = AcmeServerHarness.BaseUrl + "/acme/renewal-info/";

    private static AcmeServerHarness Harness() =>
        new AcmeServerHarness().WithCertificationAuthority(
            "CONTOSO-ISSUING-CA",
            new CertificateTemplateSpec("AcmeWebServer"));

    [Fact]
    public async Task The_directory_is_the_one_resource_that_does_not_carry_it()
    {
        using AcmeServerHarness harness = Harness();
        using HttpClient client = harness.CreateClient();

        HttpResponseMessage response = await client.GetAsync("/acme/directory", TestContext.Current.CancellationToken);

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        Assert.False(response.Headers.Contains("Link"));
    }

    [Theory]
    [InlineData("/")]
    [InlineData("/health/live")]
    [InlineData("/profiles/AcmeWebServer")]
    [InlineData("/acme-directory")]
    public async Task A_page_outside_the_ACME_resources_does_not_carry_it(string path)
    {
        // Only a path under the /acme segment is an ACME resource: a page beside it, or a path that
        // merely begins with the same letters, is none.
        using AcmeServerHarness harness = Harness();
        using HttpClient client = harness.CreateClient();

        HttpResponseMessage response = await client.GetAsync(path, TestContext.Current.CancellationToken);

        Assert.False(response.Headers.Contains("Link"));
    }

    [Theory]
    [InlineData("HEAD", HttpStatusCode.OK)]
    [InlineData("GET", HttpStatusCode.NoContent)]
    public async Task The_newNonce_resource_carries_it(string method, HttpStatusCode status)
    {
        using AcmeServerHarness harness = Harness();
        using HttpClient client = harness.CreateClient();

        HttpResponseMessage response = await client.SendAsync(
            new HttpRequestMessage(new HttpMethod(method), "/acme/new-nonce"),
            TestContext.Current.CancellationToken);

        Assert.Equal(status, response.StatusCode);
        Assert.Equal([AcmeTestClient.IndexLink], response.Headers.GetValues("Link"));
    }

    [Fact]
    public async Task Every_resource_of_an_Order_from_the_Account_to_the_certificate_carries_it()
    {
        using AcmeServerHarness harness = Harness();
        using AcmeTestClient client = new(harness);
        using ECDsa key = CertificateSigningRequests.NewKey();
        AcmeResponse registered = await client.RegisterAsync(TestContext.Current.CancellationToken);
        AcmeResponse account = await client.PostAsync(client.AccountUrl!, "", TestContext.Current.CancellationToken);
        AcmeResponse order = await client.NewOrderWithProfileAsync("AcmeWebServer", DnsName, TestContext.Current.CancellationToken);
        string authorizationUrl = RawJson.Strings(order.Body, "authorizations").Single();
        AcmeResponse authorization = await client.PostAsync(authorizationUrl, "", TestContext.Current.CancellationToken);
        AcmeChallenge challenge = AcmeTestClient.ChallengeOf(authorization.Body, "http-01");
        AcmeResponse challengeResource = await client.PostAsync(challenge.Url, "", TestContext.Current.CancellationToken);
        AcmeResponse orders = await client.PostAsync(client.AccountUrl + "/orders", "", TestContext.Current.CancellationToken);
        AcmeResponse polled = await client.PostAsync(order.Location!, "", TestContext.Current.CancellationToken);
        AcmeResponse gotOrder = await client.GetAsync(order.Location!, TestContext.Current.CancellationToken);

        Assert.Contains(AcmeTestClient.IndexLink, registered.Links);
        Assert.Contains(AcmeTestClient.IndexLink, account.Links);
        Assert.Contains(AcmeTestClient.IndexLink, order.Links);
        Assert.Contains(AcmeTestClient.IndexLink, authorization.Links);
        Assert.Contains(AcmeTestClient.IndexLink, challengeResource.Links);
        Assert.Contains(AcmeTestClient.IndexLink, orders.Links);
        Assert.Contains(AcmeTestClient.IndexLink, polled.Links);
        Assert.Contains(AcmeTestClient.IndexLink, gotOrder.Links);
    }

    [Fact]
    public async Task A_Challenge_keeps_its_up_link_beside_it()
    {
        using AcmeServerHarness harness = Harness();
        using AcmeTestClient client = new(harness);
        await client.RegisterAsync(TestContext.Current.CancellationToken);
        AcmeResponse order = await client.NewOrderWithProfileAsync("AcmeWebServer", DnsName, TestContext.Current.CancellationToken);
        string authorizationUrl = RawJson.Strings(order.Body, "authorizations").Single();
        AcmeResponse authorization = await client.PostAsync(authorizationUrl, "", TestContext.Current.CancellationToken);
        AcmeChallenge challenge = AcmeTestClient.ChallengeOf(authorization.Body, "http-01");

        AcmeResponse posted = await client.PostAsync(challenge.Url, "{}", TestContext.Current.CancellationToken);

        Assert.Equal([$"<{authorizationUrl}>;rel=\"up\"", AcmeTestClient.IndexLink], posted.Links);
    }

    [Fact]
    public async Task The_certificate_renewal_information_revocation_and_key_rollover_carry_it()
    {
        using AcmeServerHarness harness = Harness();
        using AcmeTestClient client = new(harness);
        using ECDsa key = CertificateSigningRequests.NewKey();
        X509Certificate2 certificate = await client.ObtainCertificateAsync(harness, key, TestContext.Current.CancellationToken, DnsName);
        string certificateUrl = await client.CertificateUrlAsync(TestContext.Current.CancellationToken);

        AcmeResponse downloaded = await client.PostAsync(certificateUrl, "", TestContext.Current.CancellationToken);
        AcmeResponse advice = await client.GetAsync(
            RenewalInformationUrl + AcmeTestClient.CertificateIdOf(certificate),
            TestContext.Current.CancellationToken);
        AcmeResponse revoked = await client.PostAsync(
            RevokeCertUrl,
            $$"""{"certificate":"{{Base64Url.EncodeToString(certificate.RawData)}}"}""",
            TestContext.Current.CancellationToken);
        using var newKey = AcmeSigningKey.Rs256();
        AcmeResponse rolled = await client.RollKeyAsync(newKey, TestContext.Current.CancellationToken);

        Assert.Equal(HttpStatusCode.OK, downloaded.StatusCode);
        Assert.Contains(AcmeTestClient.IndexLink, downloaded.Links);
        Assert.Equal(HttpStatusCode.OK, advice.StatusCode);
        Assert.Contains(AcmeTestClient.IndexLink, advice.Links);
        Assert.Equal(HttpStatusCode.OK, revoked.StatusCode);
        Assert.Contains(AcmeTestClient.IndexLink, revoked.Links);
        Assert.Equal(HttpStatusCode.OK, rolled.StatusCode);
        Assert.Contains(AcmeTestClient.IndexLink, rolled.Links);
    }

    [Fact]
    public async Task A_problem_document_carries_it_too()
    {
        using AcmeServerHarness harness = Harness();
        using AcmeTestClient client = new(harness);

        AcmeResponse refused = await client.PostAsync(AcmeTestClient.NewAccountUrl, "not a JWS", TestContext.Current.CancellationToken);
        AcmeResponse unknown = await client.GetAsync(AcmeServerHarness.BaseUrl + "/acme/no-such-resource", TestContext.Current.CancellationToken);

        Assert.Equal("application/problem+json", refused.ContentType);
        Assert.Contains(AcmeTestClient.IndexLink, refused.Links);
        Assert.Equal(HttpStatusCode.NotFound, unknown.StatusCode);
        Assert.Contains(AcmeTestClient.IndexLink, unknown.Links);
    }

    [Fact]
    public async Task A_rate_limit_refusal_carries_it()
    {
        using AcmeServerHarness harness = Harness().WithSetting("Acme:RateLimiting:Nonce:PermitLimit", "1");
        using HttpClient client = harness.CreateClient();

        await client.GetAsync("/acme/new-nonce", TestContext.Current.CancellationToken);
        HttpResponseMessage refused = await client.GetAsync("/acme/new-nonce", TestContext.Current.CancellationToken);

        Assert.Equal(HttpStatusCode.TooManyRequests, refused.StatusCode);
        Assert.Equal([AcmeTestClient.IndexLink], refused.Headers.GetValues("Link"));
    }
}
