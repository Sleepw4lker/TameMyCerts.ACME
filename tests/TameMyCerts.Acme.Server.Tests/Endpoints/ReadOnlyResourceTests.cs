using System.Net;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using Microsoft.AspNetCore.Http;
using TameMyCerts.Acme.Server.Middleware;
using TameMyCerts.Acme.Server.Tests.Harness;

namespace TameMyCerts.Acme.Server.Tests.Endpoints;

/// <summary>
/// The resources read with GET (the landing page, the Profile pages, the directory, renewal
/// information and both health endpoints) answer HEAD as they answer GET, without the body
/// (RFC 9110 §9.3.2), and every other method on their paths with 405 and <c>Allow</c> (RFC 9110
/// §15.5.6) rather than the fallback's 404.
/// </summary>
public sealed class ReadOnlyResourceTests
{
    private const string TemplateName = "AcmeWebServer";

    private static AcmeServerHarness Harness() =>
        new AcmeServerHarness().WithCertificationAuthority("CONTOSO-ISSUING-CA", new CertificateTemplateSpec(TemplateName));

    private static async Task<HttpResponseMessage> SendAsync(AcmeServerHarness harness, HttpMethod method, string path)
    {
        using HttpClient client = harness.CreateClient();
        using HttpRequestMessage request = new(method, path);

        return await client.SendAsync(request, TestContext.Current.CancellationToken);
    }

    /// <summary>Every response and content header, by name, with its values in order.</summary>
    private static SortedDictionary<string, string> HeadersOf(HttpResponseMessage response) =>
        new(
            response.Headers.Concat(response.Content.Headers)
                .ToDictionary(header => header.Key, header => string.Join("\n", header.Value), StringComparer.OrdinalIgnoreCase),
            StringComparer.OrdinalIgnoreCase);

    /// <summary>A HEAD answered as the GET before it was: the same status and headers, and no body.</summary>
    private static async Task AssertHeadAnswersAsGetAsync(AcmeServerHarness harness, string path, HttpStatusCode status)
    {
        using HttpResponseMessage get = await SendAsync(harness, HttpMethod.Get, path);
        using HttpResponseMessage head = await SendAsync(harness, HttpMethod.Head, path);

        Assert.Equal(status, get.StatusCode);
        Assert.NotEmpty(await get.Content.ReadAsByteArrayAsync(TestContext.Current.CancellationToken));
        Assert.Equal(get.StatusCode, head.StatusCode);
        Assert.Equal(HeadersOf(get), HeadersOf(head));
        Assert.Empty(await head.Content.ReadAsByteArrayAsync(TestContext.Current.CancellationToken));
    }

    private static async Task<X509Certificate2> ObtainAsync(AcmeServerHarness harness, AcmeTestClient client)
    {
        using ECDsa key = CertificateSigningRequests.NewKey();

        return await client.ObtainCertificateAsync(harness, key, TestContext.Current.CancellationToken, "www.example.test");
    }

    [Theory]
    [InlineData("/", HttpStatusCode.OK)]
    [InlineData("/profiles/" + TemplateName, HttpStatusCode.OK)]
    [InlineData("/profiles/Nothing", HttpStatusCode.NotFound)]
    [InlineData("/acme/directory", HttpStatusCode.OK)]
    [InlineData("/health/live", HttpStatusCode.OK)]
    [InlineData("/acme/renewal-info/not-an-identifier", HttpStatusCode.BadRequest)]
    public async Task A_HEAD_is_answered_as_a_GET_without_the_body(string path, HttpStatusCode status)
    {
        using AcmeServerHarness harness = Harness();
        await harness.RunBackgroundCycleAsync(TestContext.Current.CancellationToken);

        await AssertHeadAnswersAsGetAsync(harness, path, status);
    }

    [Fact]
    public async Task A_HEAD_on_the_readiness_report_is_answered_as_a_GET_to_a_caller_it_serves()
    {
        using AcmeServerHarness harness = Harness();
        harness.RemoteIpAddress = IPAddress.Loopback;
        await harness.RunAllCyclesAsync(TestContext.Current.CancellationToken);

        await AssertHeadAnswersAsGetAsync(harness, "/health/ready", HttpStatusCode.OK);
    }

    [Fact]
    public async Task A_HEAD_on_the_readiness_report_is_refused_to_a_caller_a_GET_is_refused_to()
    {
        // A probe that may not read the report must not learn from HEAD whether it would be 200 or 503.
        using AcmeServerHarness harness = Harness().WithList("Acme:Health:PermittedReadinessCallers", "192.0.2.0/24");
        harness.RemoteIpAddress = IPAddress.Parse("198.51.100.17");
        await harness.RunAllCyclesAsync(TestContext.Current.CancellationToken);

        await AssertHeadAnswersAsGetAsync(harness, "/health/ready", HttpStatusCode.Forbidden);
    }

    [Fact]
    public async Task A_HEAD_on_renewal_information_is_answered_as_a_GET_with_the_same_Retry_After()
    {
        using AcmeServerHarness harness = Harness();
        using AcmeTestClient client = new(harness);
        X509Certificate2 certificate = await ObtainAsync(harness, client);
        string path = "/acme/renewal-info/" + AcmeTestClient.CertificateIdOf(certificate);

        await AssertHeadAnswersAsGetAsync(harness, path, HttpStatusCode.OK);

        using HttpResponseMessage head = await SendAsync(harness, HttpMethod.Head, path);
        Assert.Equal("21600", Assert.Single(head.Headers.GetValues("Retry-After")));
    }

    [Fact]
    public async Task A_HEAD_on_the_landing_page_carries_its_own_Content_Security_Policy_and_COOP()
    {
        using AcmeServerHarness harness = Harness();

        using HttpResponseMessage head = await SendAsync(harness, HttpMethod.Head, "/");

        Assert.Equal(HttpStatusCode.OK, head.StatusCode);
        Assert.Equal("text/html", head.Content.Headers.ContentType?.MediaType);
        Assert.NotEqual(SecurityHeadersMiddleware.ContentSecurityPolicy, Assert.Single(head.Headers.GetValues("Content-Security-Policy")));
        Assert.Equal("same-origin", Assert.Single(head.Headers.GetValues("Cross-Origin-Opener-Policy")));
        Assert.Equal("nosniff", Assert.Single(head.Headers.GetValues("X-Content-Type-Options")));
    }

    [Theory]
    [InlineData("POST", "/", "GET, HEAD")]
    [InlineData("PUT", "/", "GET, HEAD")]
    [InlineData("OPTIONS", "/", "GET, HEAD")]
    [InlineData("POST", "/profiles/" + TemplateName, "GET, HEAD")]
    [InlineData("DELETE", "/profiles/Nothing", "GET, HEAD")]
    [InlineData("DELETE", "/acme/directory", "GET, HEAD, POST")]
    [InlineData("PATCH", "/acme/directory", "GET, HEAD, POST")]
    [InlineData("OPTIONS", "/acme/directory", "GET, HEAD, POST")]
    [InlineData("POST", "/acme/renewal-info/not-an-identifier", "GET, HEAD")]
    [InlineData("POST", "/health/live", "GET, HEAD")]
    [InlineData("PUT", "/health/live", "GET, HEAD")]
    [InlineData("POST", "/health/ready", "GET, HEAD")]
    [InlineData("PROPFIND", "/health/ready", "GET, HEAD")]
    public async Task Any_other_method_is_refused_with_405_and_Allow(string method, string path, string allow)
    {
        // A method no list would name (WebDAV's PROPFIND) is refused like the common ones, and
        // OPTIONS with them: there is no CORS.
        using AcmeServerHarness harness = Harness();

        using HttpResponseMessage response = await SendAsync(harness, new HttpMethod(method), path);

        Assert.Equal(HttpStatusCode.MethodNotAllowed, response.StatusCode);
        Assert.Equal(allow, string.Join(", ", response.Content.Headers.Allow));
        Assert.Equal("application/problem+json", response.Content.Headers.ContentType?.MediaType);
        Assert.Equal(
            $$"""{"type":"urn:ietf:params:acme:error:malformed","detail":"This resource answers only the methods in Allow: {{allow}}.","status":405}""",
            await response.Content.ReadAsStringAsync(TestContext.Current.CancellationToken));
        Assert.Equal(SecurityHeadersMiddleware.ContentSecurityPolicy, Assert.Single(response.Headers.GetValues("Content-Security-Policy")));
        Assert.Equal("nosniff", Assert.Single(response.Headers.GetValues("X-Content-Type-Options")));
    }

    [Fact]
    public async Task The_refusal_of_other_methods_leaves_the_directory_s_GET_and_POST_as_GET_their_own()
    {
        // The refusal is mapped with no method, and an endpoint with one outranks it.
        using AcmeServerHarness harness = Harness();
        await harness.RunBackgroundCycleAsync(TestContext.Current.CancellationToken);
        using AcmeTestClient client = new(harness);
        await client.RegisterAsync(TestContext.Current.CancellationToken);

        AcmeResponse get = await client.GetAsync(AcmeTestClient.DirectoryUrl, TestContext.Current.CancellationToken);
        AcmeResponse postAsGet = await client.PostAsync(AcmeTestClient.DirectoryUrl, "", TestContext.Current.CancellationToken);

        Assert.Equal(HttpStatusCode.OK, get.StatusCode);
        Assert.Equal(HttpStatusCode.OK, postAsGet.StatusCode);
        Assert.Equal(get.Body, postAsGet.Body);
    }

    [Theory]
    [InlineData("HEAD", "/acme/no-such-resource")]
    [InlineData("DELETE", "/acme/no-such-resource")]
    [InlineData("HEAD", "/health")]
    [InlineData("POST", "/profiles")]
    public async Task A_path_that_is_no_resource_keeps_the_fallback_404_whatever_the_method(string method, string path)
    {
        using AcmeServerHarness harness = Harness();

        using HttpResponseMessage response = await SendAsync(harness, new HttpMethod(method), path);

        Assert.Equal(HttpStatusCode.NotFound, response.StatusCode);
        Assert.Empty(response.Content.Headers.Allow);
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task A_HEAD_hands_the_response_back_to_the_middleware_above_with_its_own_body_stream_whether_or_not_the_handler_throws(bool throws)
    {
        // The middleware above the HEAD handling, the protocol trace among them, write to and
        // restore the body stream they handed down; only what the handler wrote is dropped.
        using MemoryStream original = new();
        DefaultHttpContext context = new();
        context.Request.Method = HttpMethods.Head;
        context.Response.Body = original;
        HeadResponseMiddleware middleware = new(async handled =>
        {
            await handled.Response.WriteAsync("dropped", TestContext.Current.CancellationToken);

            if (throws)
            {
                throw new InvalidOperationException("The handler failed.");
            }
        });

        Exception? thrown = await Record.ExceptionAsync(() => middleware.InvokeAsync(context));

        Assert.Equal(throws, thrown is InvalidOperationException);
        Assert.Same(original, context.Response.Body);
        Assert.Equal(0, original.Length);
    }
}
