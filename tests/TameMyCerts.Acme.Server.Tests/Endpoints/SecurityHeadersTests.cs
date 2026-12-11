using System.Net;
using System.Security.Cryptography;
using TameMyCerts.Acme.Server.Middleware;
using TameMyCerts.Acme.Server.Protocol;
using TameMyCerts.Acme.Server.Tests.Harness;

namespace TameMyCerts.Acme.Server.Tests.Endpoints;

/// <summary>
/// Every response, error responses included, carries <c>X-Content-Type-Options: nosniff</c>,
/// <c>Referrer-Policy: no-referrer</c> and <c>Cross-Origin-Resource-Policy: same-site</c>. A
/// response that is not a page carries <c>Content-Security-Policy: default-src 'none';
/// frame-ancestors 'none'</c>; the pages keep their own policy and alone carry
/// <c>Cross-Origin-Opener-Policy: same-origin</c>.
/// </summary>
public sealed class SecurityHeadersTests
{
    private const string DnsName = "www.example.test";

    private static AcmeServerHarness Harness(string scheme = "https") =>
        new AcmeServerHarness { RequestScheme = scheme }.WithCertificationAuthority(
            "CONTOSO-ISSUING-CA",
            new CertificateTemplateSpec("AcmeWebServer"));

    private static async Task<HttpResponseMessage> GetAsync(AcmeServerHarness harness, string path)
    {
        await harness.RunBackgroundCycleAsync(TestContext.Current.CancellationToken);
        using HttpClient client = harness.CreateClient();

        return await client.GetAsync(path, TestContext.Current.CancellationToken);
    }

    private static void AssertEveryResponseHeaders(HttpResponseMessage response)
    {
        Assert.Equal("nosniff", Assert.Single(response.Headers.GetValues("X-Content-Type-Options")));
        Assert.Equal("no-referrer", Assert.Single(response.Headers.GetValues("Referrer-Policy")));
        Assert.Equal("same-site", Assert.Single(response.Headers.GetValues("Cross-Origin-Resource-Policy")));
    }

    private static string? Header(HttpResponseMessage response, string name) =>
        response.Headers.TryGetValues(name, out IEnumerable<string>? values) ? Assert.Single(values) : null;

    [Theory]
    [InlineData("/", HttpStatusCode.OK, "text/html")]
    [InlineData("/profiles/AcmeWebServer", HttpStatusCode.OK, "text/html")]
    [InlineData("/acme/directory", HttpStatusCode.OK, "application/json")]
    [InlineData("/no-such-resource", HttpStatusCode.NotFound, "application/problem+json")]
    [InlineData("/health/live", HttpStatusCode.OK, null)]
    public async Task Every_response_carries_nosniff_no_referrer_and_same_site(string path, HttpStatusCode status, string? mediaType)
    {
        using AcmeServerHarness harness = Harness();

        HttpResponseMessage response = await GetAsync(harness, path);

        Assert.Equal(status, response.StatusCode);
        if (mediaType is not null)
        {
            Assert.Equal(mediaType, response.Content.Headers.ContentType?.MediaType);
        }

        AssertEveryResponseHeaders(response);
    }

    [Fact]
    public async Task The_refusal_of_a_request_in_clear_carries_them_too()
    {
        using AcmeServerHarness harness = Harness(Uri.UriSchemeHttp);

        HttpResponseMessage response = await GetAsync(harness, "/acme/directory");

        Assert.Equal(HttpStatusCode.Forbidden, response.StatusCode);
        AssertEveryResponseHeaders(response);
        Assert.Equal(SecurityHeadersMiddleware.ContentSecurityPolicy, Header(response, "Content-Security-Policy"));
    }

    [Fact]
    public async Task A_downloaded_certificate_carries_them_and_keeps_its_own_caching()
    {
        using AcmeServerHarness harness = Harness();
        using AcmeTestClient client = new(harness);
        await client.RegisterAsync(TestContext.Current.CancellationToken);
        AcmeResponse order = await client.MakeReadyAsync(harness, TestContext.Current.CancellationToken, ("dns", DnsName));
        using ECDsa key = CertificateSigningRequests.NewKey();
        AcmeResponse finalized = await client.FinalizeAsync(order, CertificateSigningRequests.WithoutSubject(key, DnsName), TestContext.Current.CancellationToken);

        AcmeResponse certificate = await client.PostAsync(RawJson.Text(finalized.Body, "certificate"), "", TestContext.Current.CancellationToken);

        Assert.Equal(HttpStatusCode.OK, certificate.StatusCode);
        Assert.Equal("application/pem-certificate-chain", certificate.ContentType);
        AssertEveryResponseHeaders(certificate.Response);
        Assert.Null(certificate.Response.Headers.CacheControl);
    }

    [Theory]
    [InlineData("/acme/directory")]
    [InlineData("/no-such-resource")]
    [InlineData("/profiles/NoSuchProfile")]
    public async Task A_response_that_is_not_a_page_allows_nothing_and_no_frame(string path)
    {
        using AcmeServerHarness harness = Harness();

        HttpResponseMessage response = await GetAsync(harness, path);

        Assert.Equal("default-src 'none'; frame-ancestors 'none'", Header(response, "Content-Security-Policy"));
        Assert.Null(Header(response, "Cross-Origin-Opener-Policy"));
    }

    [Theory]
    [InlineData("/")]
    [InlineData("/profiles/AcmeWebServer")]
    public async Task A_page_keeps_its_own_policy_and_alone_isolates_its_browsing_context(string path)
    {
        using AcmeServerHarness harness = Harness();

        HttpResponseMessage response = await GetAsync(harness, path);

        Assert.Equal(HtmlPageStyle.ContentSecurityPolicy, Header(response, "Content-Security-Policy"));
        Assert.Equal("same-origin", Header(response, "Cross-Origin-Opener-Policy"));
    }

    [Fact]
    public async Task No_other_response_isolates_its_browsing_context()
    {
        using AcmeServerHarness harness = Harness();

        HttpResponseMessage health = await GetAsync(harness, "/health/live");

        Assert.Null(Header(health, "Cross-Origin-Opener-Policy"));
    }
}
