using System.Net;
using TameMyCerts.Acme.Server.Tests.Harness;

namespace TameMyCerts.Acme.Server.Tests.Endpoints;

/// <summary>
/// RFC 8555 §6.3: a GET on a resource that is only ever POSTed to is 405 with <c>malformed</c>, not
/// the 404 of a path that is no resource at all.
/// </summary>
public sealed class PostOnlyResourceTests
{
    private const string PostOnlyRefusal =
        """{"type":"urn:ietf:params:acme:error:malformed","detail":"This resource answers only a POST, as RFC 8555 section 6.3 requires.","status":405}""";

    private static AcmeServerHarness Harness() =>
        new AcmeServerHarness().WithCertificationAuthority(
            "CONTOSO-ISSUING-CA",
            new CertificateTemplateSpec("AcmeWebServer"));

    [Theory]
    [InlineData("/acme/new-account")]
    [InlineData("/acme/new-order")]
    [InlineData("/acme/revoke-cert")]
    [InlineData("/acme/key-change")]
    [InlineData("/acme/order/AAAAAAAAAAAAAAAAAAAAAA/finalize")]
    public async Task A_plain_GET_on_a_POST_only_resource_is_refused_with_405_malformed(string path)
    {
        using AcmeServerHarness harness = Harness();
        using HttpClient client = harness.CreateClient();

        HttpResponseMessage response = await client.GetAsync(path, TestContext.Current.CancellationToken);

        Assert.Equal(HttpStatusCode.MethodNotAllowed, response.StatusCode);
        Assert.Equal("application/problem+json", response.Content.Headers.ContentType?.MediaType);
        Assert.Equal("POST", Assert.Single(response.Content.Headers.Allow));
        Assert.Equal(PostOnlyRefusal, await response.Content.ReadAsStringAsync(TestContext.Current.CancellationToken));
    }

    [Theory]
    [InlineData("/acme/new-account")]
    [InlineData("/acme/order/AAAAAAAAAAAAAAAAAAAAAA/finalize")]
    [InlineData("/acme/account/AAAAAAAAAAAAAAAAAAAAAA")]
    public async Task A_HEAD_on_a_POST_only_resource_is_refused_with_405_as_a_GET_is(string path)
    {
        // RFC 9110 §9.3.2: HEAD is a GET without the body, so the status and Allow are the same.
        using AcmeServerHarness harness = Harness();
        using HttpClient client = harness.CreateClient();
        using HttpRequestMessage request = new(HttpMethod.Head, path);

        HttpResponseMessage response = await client.SendAsync(request, TestContext.Current.CancellationToken);

        Assert.Equal(HttpStatusCode.MethodNotAllowed, response.StatusCode);
        Assert.Equal("POST", Assert.Single(response.Content.Headers.Allow));
    }

    [Fact]
    public async Task A_plain_GET_on_a_path_that_is_no_ACME_resource_keeps_its_404()
    {
        using AcmeServerHarness harness = Harness();
        using HttpClient client = harness.CreateClient();

        HttpResponseMessage response = await client.GetAsync("/acme/no-such-resource", TestContext.Current.CancellationToken);

        Assert.Equal(HttpStatusCode.NotFound, response.StatusCode);
        Assert.Empty(response.Content.Headers.Allow);
    }
}
