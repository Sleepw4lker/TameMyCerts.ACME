using System.Net;
using TameMyCerts.Acme.Server.Tests.Harness;

namespace TameMyCerts.Acme.Server.Tests.Endpoints;

/// <summary>
/// Every response over HTTPS tells a browser to use HTTPS for the next year, with no
/// <c>includeSubDomains</c> and no <c>preload</c> (ADR 0075). The refusal of a request in clear
/// carries no Strict-Transport-Security: it is still a 403, never a redirect, and a browser would
/// ignore the header over HTTP anyway (RFC 6797 section 7.2).
/// </summary>
public sealed class StrictTransportSecurityTests
{
    private const string OneYear = "max-age=31536000";

    private static AcmeServerHarness Harness(string scheme) =>
        new AcmeServerHarness { RequestScheme = scheme }.WithCertificationAuthority(
            "CONTOSO-ISSUING-CA",
            new CertificateTemplateSpec("AcmeWebServer"));

    [Theory]
    [InlineData("/acme/directory", HttpStatusCode.OK)]
    [InlineData("/", HttpStatusCode.OK)]
    [InlineData("/health/live", HttpStatusCode.OK)]
    [InlineData("/no-such-resource", HttpStatusCode.NotFound)]
    public async Task A_response_over_HTTPS_carries_HSTS_for_one_year(string path, HttpStatusCode status)
    {
        using AcmeServerHarness harness = Harness(Uri.UriSchemeHttps);
        await harness.RunBackgroundCycleAsync(TestContext.Current.CancellationToken);
        using HttpClient client = harness.CreateClient();

        HttpResponseMessage response = await client.GetAsync(AcmeServerHarness.BaseUrl + path, TestContext.Current.CancellationToken);

        Assert.Equal(status, response.StatusCode);
        Assert.Equal(OneYear, Assert.Single(response.Headers.GetValues("Strict-Transport-Security")));
    }

    [Fact]
    public async Task A_request_to_localhost_carries_none_because_only_the_host_itself_names_it()
    {
        using AcmeServerHarness harness = Harness(Uri.UriSchemeHttps);
        using HttpClient client = harness.CreateClient();

        HttpResponseMessage response = await client.GetAsync("https://localhost/health/live", TestContext.Current.CancellationToken);

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        Assert.False(response.Headers.Contains("Strict-Transport-Security"));
    }

    [Fact]
    public async Task The_refusal_of_a_request_in_clear_carries_no_HSTS_and_no_redirect()
    {
        using AcmeServerHarness harness = Harness(Uri.UriSchemeHttp);
        using HttpClient client = harness.CreateClient();

        HttpResponseMessage response = await client.GetAsync(AcmeServerHarness.BaseUrl + "/", TestContext.Current.CancellationToken);

        Assert.Equal(HttpStatusCode.Forbidden, response.StatusCode);
        Assert.Null(response.Headers.Location);
        Assert.False(response.Headers.Contains("Strict-Transport-Security"));
    }
}
