using System.Net;
using Microsoft.Extensions.Logging;
using TameMyCerts.Acme.Server.Tests.Fakes;
using TameMyCerts.Acme.Server.Tests.Harness;

namespace TameMyCerts.Acme.Server.Tests.Endpoints;

/// <summary>
/// ACME is served over HTTPS only (RFC 8555 section 6.1, ADR 0075): a request that did not arrive
/// over TLS is refused with 403 <c>httpsRequired</c> on every endpoint, with no redirect and no
/// nonce, whatever a forwarding header says.
/// </summary>
public sealed class HttpsOnlyTests
{
    private const string Refusal =
        """{"type":"https://docs.tamemycerts.com/acme-server/problems/httpsRequired","detail":"The ACME Server is served over HTTPS only (RFC 8555 section 6.1). Use https://acme.example.test/ instead.","status":403}""";

    private static AcmeServerHarness InClear() =>
        new AcmeServerHarness { RequestScheme = Uri.UriSchemeHttp }.WithCertificationAuthority(
            "CONTOSO-ISSUING-CA",
            new CertificateTemplateSpec("AcmeWebServer"));

    [Theory]
    [InlineData("GET", "/acme/directory")]
    [InlineData("GET", "/acme/CONTOSO-ISSUING-CA/AcmeWebServer/directory")]
    [InlineData("GET", "/acme/new-nonce")]
    [InlineData("HEAD", "/acme/new-nonce")]
    [InlineData("POST", "/acme/new-account")]
    [InlineData("POST", "/acme/new-order")]
    [InlineData("GET", "/health/live")]
    [InlineData("GET", "/health/ready")]
    [InlineData("GET", "/profiles/AcmeWebServer")]
    [InlineData("GET", "/no-such-resource")]
    public async Task Every_endpoint_refuses_a_request_in_clear_with_403_and_no_nonce(string method, string path)
    {
        using AcmeServerHarness harness = InClear();
        using HttpClient client = harness.CreateClient();
        client.DefaultRequestHeaders.Add("X-Forwarded-Proto", "https");

        HttpResponseMessage response = await client.SendAsync(
            new HttpRequestMessage(new HttpMethod(method), path),
            TestContext.Current.CancellationToken);

        Assert.Equal(HttpStatusCode.Forbidden, response.StatusCode);
        Assert.Null(response.Headers.Location);
        Assert.False(response.Headers.Contains("Replay-Nonce"));
        Assert.Equal("application/problem+json", response.Content.Headers.ContentType?.MediaType);

        if (method is not "HEAD")
        {
            Assert.Equal(Refusal, await response.Content.ReadAsStringAsync(TestContext.Current.CancellationToken));
        }
    }

    [Fact]
    public async Task A_request_over_TLS_is_served()
    {
        using AcmeServerHarness harness = new AcmeServerHarness().WithCertificationAuthority(
            "CONTOSO-ISSUING-CA",
            new CertificateTemplateSpec("AcmeWebServer"));
        using HttpClient client = harness.CreateClient();

        HttpResponseMessage response = await client.GetAsync("/acme/directory", TestContext.Current.CancellationToken);

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
    }

    private static AcmeServerHarness LoggingInformation() =>
        InClear().WithSetting("Logging:LogLevel:Default", "Information");

    [Fact]
    public async Task A_refusal_is_logged_once_at_Information_with_the_callers_address_and_the_correlation_ID()
    {
        using AcmeServerHarness harness = LoggingInformation();
        using HttpClient client = harness.CreateClient();

        await client.GetAsync("/acme/directory", TestContext.Current.CancellationToken);

        LogCaptureEntry entry = Assert.Single(
            harness.Log.Entries,
            e => e.Message.Contains("did not arrive over HTTPS", StringComparison.Ordinal));
        Assert.Equal(LogLevel.Information, entry.Level);
        Assert.Equal(
            "A request from 203.0.113.10 did not arrive over HTTPS and is answered 403 httpsRequired.",
            entry.Message);
        Assert.Single(harness.Log.Entries, e => e.Message.Contains("httpsRequired", StringComparison.Ordinal));
    }

    [Fact]
    public async Task A_refusal_without_a_client_address_names_it_unknown()
    {
        using AcmeServerHarness harness = LoggingInformation();
        harness.RemoteIpAddress = null;
        using HttpClient client = harness.CreateClient();

        await client.GetAsync("/acme/directory", TestContext.Current.CancellationToken);

        Assert.Single(
            harness.Log.Entries,
            e => e.Message.StartsWith("A request from unknown did not arrive over HTTPS", StringComparison.Ordinal));
    }
}
