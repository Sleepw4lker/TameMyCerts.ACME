using System.Net;
using TameMyCerts.Acme.Server.Tests.Harness;

namespace TameMyCerts.Acme.Server.Tests.Endpoints;

/// <summary>
/// RFC 8555 §6.3: the directory and newNonce answer a POST-as-GET as well as a GET. The request is
/// an Account's like on every other resource, so a forged, anonymous or deactivated one is refused
/// as there, and a payload makes it something other than a POST-as-GET.
/// </summary>
public sealed class PostAsGetDirectoryAndNonceTests
{
    private const string Pattern = "^[0-9a-f]{32}$";

    private static AcmeServerHarness Harness() =>
        new AcmeServerHarness().WithCertificationAuthority(
            "CONTOSO-ISSUING-CA",
            new CertificateTemplateSpec("AcmeWebServer"));

    private static async Task<AcmeTestClient> RegisteredAsync(AcmeServerHarness harness)
    {
        AcmeTestClient client = new(harness);
        await client.RegisterAsync(TestContext.Current.CancellationToken);

        return client;
    }

    [Fact]
    public async Task A_POST_as_GET_to_newNonce_is_200_with_a_fresh_nonce_and_no_store_caching()
    {
        using AcmeServerHarness harness = Harness();
        using AcmeTestClient client = await RegisteredAsync(harness);

        AcmeResponse response = await client.PostAsync(AcmeTestClient.NewNonceUrl, "", TestContext.Current.CancellationToken);

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        Assert.Matches(Pattern, response.ReplayNonce!);
        Assert.Equal("no-store", response.Header("Cache-Control"));
        Assert.Empty(response.Body);
    }

    [Fact]
    public async Task The_nonce_a_POST_as_GET_to_newNonce_carried_is_consumed()
    {
        using AcmeServerHarness harness = Harness();
        using AcmeTestClient client = await RegisteredAsync(harness);
        string nonce = await client.NewNonceAsync(TestContext.Current.CancellationToken);

        AcmeResponse first = await client.PostAsync(
            AcmeTestClient.NewNonceUrl, "", TestContext.Current.CancellationToken, request => request.Nonce = nonce);
        AcmeResponse replayed = await client.PostAsync(
            AcmeTestClient.NewNonceUrl, "", TestContext.Current.CancellationToken, request => request.Nonce = nonce);

        Assert.Equal(HttpStatusCode.OK, first.StatusCode);
        Assert.Equal(HttpStatusCode.BadRequest, replayed.StatusCode);
        Assert.Contains("urn:ietf:params:acme:error:badNonce", replayed.Body);
    }

    [Fact]
    public async Task The_nonce_a_POST_as_GET_to_newNonce_returns_signs_the_next_request()
    {
        using AcmeServerHarness harness = Harness();
        using AcmeTestClient client = await RegisteredAsync(harness);
        AcmeResponse refreshed = await client.PostAsync(AcmeTestClient.NewNonceUrl, "", TestContext.Current.CancellationToken);

        AcmeResponse next = await client.PostAsync(
            AcmeTestClient.NewAccountUrl,
            "{}",
            TestContext.Current.CancellationToken,
            request =>
            {
                request.Nonce = refreshed.ReplayNonce;
                request.Kid = null;
                request.JwkJson = client.Key.Jwk;
            });

        Assert.Equal(HttpStatusCode.OK, next.StatusCode);
    }

    [Fact]
    public async Task A_POST_as_GET_to_the_directory_returns_the_directory_with_a_nonce()
    {
        using AcmeServerHarness harness = Harness();
        using AcmeTestClient client = await RegisteredAsync(harness);
        AcmeResponse got = await client.GetAsync(AcmeTestClient.DirectoryUrl, TestContext.Current.CancellationToken);

        AcmeResponse posted = await client.PostAsync(AcmeTestClient.DirectoryUrl, "", TestContext.Current.CancellationToken);

        Assert.Equal(HttpStatusCode.OK, posted.StatusCode);
        Assert.Equal(got.Body, posted.Body);
        Assert.Matches(Pattern, posted.ReplayNonce!);
    }

    [Fact]
    public async Task A_POST_as_GET_to_the_directory_is_refused_while_no_Profile_is_offered()
    {
        using AcmeServerHarness harness = new AcmeServerHarness().WithCertificationAuthority(
            "CONTOSO-ISSUING-CA",
            new CertificateTemplateSpec("AcmeWebServer") { EnrollPermitted = false });
        using AcmeTestClient client = await RegisteredAsync(harness);

        AcmeResponse posted = await client.PostAsync(AcmeTestClient.DirectoryUrl, "", TestContext.Current.CancellationToken);

        Assert.Equal(HttpStatusCode.ServiceUnavailable, posted.StatusCode);
        Assert.Equal("300", posted.Header("Retry-After"));
        Assert.Contains("https://docs.tamemycerts.com/acme-server/problems/noProfileOffered", posted.Body);
        Assert.Matches(Pattern, posted.ReplayNonce!);
    }

    [Theory]
    [InlineData(AcmeTestClient.NewNonceUrl)]
    [InlineData(AcmeTestClient.DirectoryUrl)]
    public async Task A_POST_signed_with_a_jwk_instead_of_a_kid_is_refused(string url)
    {
        using AcmeServerHarness harness = Harness();
        using AcmeTestClient client = await RegisteredAsync(harness);

        AcmeResponse response = await client.PostAsync(
            url,
            "",
            TestContext.Current.CancellationToken,
            request =>
            {
                request.Kid = null;
                request.JwkJson = client.Key.Jwk;
            });

        Assert.Equal(HttpStatusCode.BadRequest, response.StatusCode);
        Assert.Contains("urn:ietf:params:acme:error:malformed", response.Body);
    }

    [Theory]
    [InlineData(AcmeTestClient.NewNonceUrl)]
    [InlineData(AcmeTestClient.DirectoryUrl)]
    public async Task A_POST_with_a_bad_signature_is_refused(string url)
    {
        using AcmeServerHarness harness = Harness();
        using AcmeTestClient client = await RegisteredAsync(harness);

        AcmeResponse response = await client.PostAsync(
            url, "", TestContext.Current.CancellationToken, request => request.SignWith = input => new byte[64]);

        Assert.Equal(HttpStatusCode.BadRequest, response.StatusCode);
        Assert.Contains("\"detail\":\"JWS verification error\"", response.Body);
    }

    [Theory]
    [InlineData(AcmeTestClient.NewNonceUrl)]
    [InlineData(AcmeTestClient.DirectoryUrl)]
    public async Task A_POST_by_a_deactivated_Account_is_refused(string url)
    {
        using AcmeServerHarness harness = Harness();
        using AcmeTestClient client = await RegisteredAsync(harness);
        await client.PostAsync(client.AccountUrl!, """{"status":"deactivated"}""", TestContext.Current.CancellationToken);

        AcmeResponse response = await client.PostAsync(url, "", TestContext.Current.CancellationToken);

        Assert.Equal(HttpStatusCode.Forbidden, response.StatusCode);
        Assert.Contains("The Account is deactivated.", response.Body);
    }

    [Theory]
    [InlineData(AcmeTestClient.NewNonceUrl)]
    [InlineData(AcmeTestClient.DirectoryUrl)]
    public async Task A_POST_with_a_payload_is_not_a_POST_as_GET_and_is_refused_as_malformed(string url)
    {
        using AcmeServerHarness harness = Harness();
        using AcmeTestClient client = await RegisteredAsync(harness);

        AcmeResponse response = await client.PostAsync(url, "{}", TestContext.Current.CancellationToken);

        Assert.Equal(HttpStatusCode.BadRequest, response.StatusCode);
        Assert.Equal(
            """{"type":"urn:ietf:params:acme:error:malformed","detail":"This resource answers a POST-as-GET, whose payload is empty, as RFC 8555 section 6.3 describes.","status":400}""",
            response.Body);
        Assert.Matches(Pattern, response.ReplayNonce!);
    }
}
