using System.Net;
using TameMyCerts.Acme.Server.Protocol;
using TameMyCerts.Acme.Server.Tests.Harness;

namespace TameMyCerts.Acme.Server.Tests.Endpoints;

/// <summary>
/// The page each Profile's URL in <c>meta.profiles</c> points to (draft-ietf-acme-profiles-02,
/// ADR 0050): public, minimal HTML, every template-derived text encoded, 404 for what the
/// directory does not offer.
/// </summary>
public sealed class ProfilePageTests
{
    private const string CertificationAuthority = "CONTOSO-ISSUING-CA";

    private static async Task<(HttpResponseMessage Response, string Body)> GetAsync(AcmeServerHarness harness, string path)
    {
        using HttpClient client = harness.CreateClient();
        HttpResponseMessage response = await client.GetAsync(path, TestContext.Current.CancellationToken);

        return (response, await response.Content.ReadAsStringAsync(TestContext.Current.CancellationToken));
    }

    [Fact]
    public async Task Serves_the_description_the_key_and_the_extended_key_usages_to_anyone()
    {
        using AcmeServerHarness harness = new AcmeServerHarness().WithCertificationAuthority(
            CertificationAuthority,
            new CertificateTemplateSpec("AcmeWebServer") { DisplayName = "ACME Web Server" });

        (HttpResponseMessage response, string body) = await GetAsync(harness, "/profiles/AcmeWebServer");

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        Assert.Equal("text/html", response.Content.Headers.ContentType?.MediaType);
        Assert.Equal("utf-8", response.Content.Headers.ContentType?.CharSet);
        Assert.Contains("<h1>AcmeWebServer</h1>", body);
        Assert.Contains("<p>ACME Web Server (ECDSA P-256)</p>", body);
        Assert.Contains("<dt>Key</dt><dd>ECDSA P-256</dd>", body);
        Assert.Contains("<dt>Extended key usages</dt><dd>Server Authentication <span class=\"oid\">(1.3.6.1.5.5.7.3.1)</span></dd>", body);
        Assert.Equal(HtmlPageStyle.ContentSecurityPolicy, Assert.Single(response.Headers.GetValues("Content-Security-Policy")));
        Assert.Equal("nosniff", Assert.Single(response.Headers.GetValues("X-Content-Type-Options")));
        Assert.Equal("no-store", response.Headers.CacheControl?.ToString());
        Assert.False(response.Headers.Contains("Link"));
    }

    [Theory]
    [InlineData(1825 * 24 * 3600L, "5 years")]
    [InlineData(365 * 24 * 3600L, "1 year")]
    [InlineData(42 * 24 * 3600L, "6 weeks")]
    [InlineData(7 * 24 * 3600L, "1 week")]
    [InlineData(90 * 24 * 3600L, "90 days")]
    [InlineData(24 * 3600L, "1 day")]
    [InlineData(36 * 3600L, "36 hours")]
    [InlineData(3600L, "1 hour")]
    [InlineData(90 * 60L, "90 minutes")]
    [InlineData(60L, "1 minute")]
    [InlineData(45L, "45 seconds")]
    [InlineData(1L, "1 second")]
    public async Task Shows_the_validity_period_in_the_largest_whole_unit_with_a_note_the_Certification_Authority_can_shorten_it(
        long seconds,
        string expected)
    {
        using AcmeServerHarness harness = new AcmeServerHarness().WithCertificationAuthority(
            CertificationAuthority,
            new CertificateTemplateSpec("AcmeWebServer") { ExpirationPeriod = TimeSpan.FromSeconds(seconds) });

        (_, string body) = await GetAsync(harness, "/profiles/AcmeWebServer");

        Assert.Contains($"<dt>Validity period</dt><dd>{expected}</dd>", body);
        Assert.Contains("<p class=\"muted\">The Certification Authority's own validity period setting can shorten this period.</p>", body);
    }

    [Fact]
    public async Task Leaves_the_validity_period_out_when_the_template_carries_none()
    {
        using AcmeServerHarness harness = new AcmeServerHarness().WithCertificationAuthority(
            CertificationAuthority,
            new CertificateTemplateSpec("AcmeWebServer") { ExpirationPeriod = null });

        (HttpResponseMessage response, string body) = await GetAsync(harness, "/profiles/AcmeWebServer");

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        Assert.DoesNotContain("Validity period", body);
        Assert.DoesNotContain("shorten", body);
    }

    [Fact]
    public async Task Leaves_the_validity_period_out_when_it_is_under_a_second()
    {
        using AcmeServerHarness harness = new AcmeServerHarness().WithCertificationAuthority(
            CertificationAuthority,
            new CertificateTemplateSpec("AcmeWebServer") { ExpirationPeriod = TimeSpan.FromMilliseconds(500) });

        (HttpResponseMessage response, string body) = await GetAsync(harness, "/profiles/AcmeWebServer");

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        Assert.Contains("<h1>AcmeWebServer</h1>", body);
        Assert.DoesNotContain("Validity period", body);
        Assert.DoesNotContain("shorten", body);
    }

    [Fact]
    public async Task Encodes_every_text_that_comes_from_the_Certificate_Template()
    {
        using AcmeServerHarness harness = new AcmeServerHarness().WithCertificationAuthority(
            CertificationAuthority,
            new CertificateTemplateSpec("Web<b>&Server")
            {
                DisplayName = "<script>alert(\"x\")</script> & more",
                ExtendedKeyUsages = ["1.3.6.1.5.5.7.3.1", "1.3.6.1.4.1.99999.9"],
            });
        harness.ActiveDirectory.AddApplicationPolicy("1.3.6.1.4.1.99999.9", "<i>Badge</i>");

        (HttpResponseMessage response, string body) = await GetAsync(harness, "/profiles/Web%3Cb%3E%26Server");

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        Assert.DoesNotContain("<script>", body);
        Assert.DoesNotContain("<b>", body);
        Assert.DoesNotContain("<i>", body);
        Assert.Contains("&lt;script&gt;alert(&quot;x&quot;)&lt;/script&gt; &amp; more (ECDSA P-256)", body);
        Assert.Contains("<h1>Web&lt;b&gt;&amp;Server</h1>", body);
        Assert.Contains("<dd>&lt;i&gt;Badge&lt;/i&gt; <span class=\"oid\">(1.3.6.1.4.1.99999.9)</span>, Server Authentication <span class=\"oid\">(1.3.6.1.5.5.7.3.1)</span></dd>", body);
    }

    [Theory]
    [InlineData("Web Server,One", "Web%20Server%2COne")]
    [InlineData("A/B", "A%2FB")]
    [InlineData("A%2FB", "A%252FB")]
    [InlineData("100%", "100%25")]
    [InlineData("Why?Not", "Why%3FNot")]
    [InlineData("Number#1", "Number%231")]
    public async Task Is_found_under_the_URL_the_directory_gives_even_when_the_name_needs_escaping(string name, string escaped)
    {
        using AcmeServerHarness harness = new AcmeServerHarness().WithCertificationAuthority(
            CertificationAuthority,
            new CertificateTemplateSpec(name));

        (_, string directory) = await GetAsync(harness, "/acme/directory");

        Assert.Contains($$""""profiles":{"{{name}}":"https://acme.example.test/profiles/{{escaped}}"}"""", directory);

        (HttpResponseMessage response, string body) = await GetAsync(harness, "/profiles/" + escaped);

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        Assert.Contains($"<h1>{name}</h1>", body);
    }

    [Theory]
    [InlineData("Zertifikat für Webserver")]
    [InlineData("ウェブサーバー")]
    public async Task Is_found_under_the_URL_the_directory_gives_when_the_name_is_not_ASCII(string name)
    {
        using AcmeServerHarness harness = new AcmeServerHarness().WithCertificationAuthority(
            CertificationAuthority,
            new CertificateTemplateSpec(name));

        (HttpResponseMessage response, _) = await GetAsync(harness, "/profiles/" + Uri.EscapeDataString(name));

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
    }

    [Fact]
    public async Task Tells_apart_a_name_holding_a_slash_from_one_holding_its_escape()
    {
        using AcmeServerHarness harness = new AcmeServerHarness().WithCertificationAuthority(
            CertificationAuthority,
            new CertificateTemplateSpec("A/B"),
            new CertificateTemplateSpec("A%2FB"));

        (HttpResponseMessage slash, string slashBody) = await GetAsync(harness, "/profiles/A%2FB");
        (HttpResponseMessage escape, string escapeBody) = await GetAsync(harness, "/profiles/A%252FB");

        Assert.Equal(HttpStatusCode.OK, slash.StatusCode);
        Assert.Contains("<h1>A/B</h1>", slashBody);
        Assert.Equal(HttpStatusCode.OK, escape.StatusCode);
        Assert.Contains("<h1>A%2FB</h1>", escapeBody);
    }

    [Fact]
    public async Task Is_found_when_the_URL_carries_a_query()
    {
        using AcmeServerHarness harness = new AcmeServerHarness().WithCertificationAuthority(
            CertificationAuthority,
            new CertificateTemplateSpec("A/B"));

        (HttpResponseMessage response, string body) = await GetAsync(harness, "/profiles/A%2FB?view=a/b");

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        Assert.Contains("<h1>A/B</h1>", body);
    }

    [Fact]
    public async Task Is_found_by_the_routed_name_when_the_host_gives_no_request_target()
    {
        using AcmeServerHarness harness = new AcmeServerHarness().WithCertificationAuthority(
            CertificationAuthority,
            new CertificateTemplateSpec("Web Server,One"));
        harness.WithholdsRequestTarget = true;

        (HttpResponseMessage response, string body) = await GetAsync(harness, "/profiles/Web%20Server%2COne");

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        Assert.Contains("<h1>Web Server,One</h1>", body);
    }

    [Fact]
    public async Task Is_found_when_the_URL_ends_in_a_slash()
    {
        using AcmeServerHarness harness = new AcmeServerHarness().WithCertificationAuthority(
            CertificationAuthority,
            new CertificateTemplateSpec("A/B"));

        (HttpResponseMessage response, string body) = await GetAsync(harness, "/profiles/A%2FB/");

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        Assert.Contains("<h1>A/B</h1>", body);
    }

    [Fact]
    public async Task Answers_404_for_a_path_that_holds_more_than_one_segment_after_the_prefix()
    {
        using AcmeServerHarness harness = new AcmeServerHarness().WithCertificationAuthority(
            CertificationAuthority,
            new CertificateTemplateSpec("A/B"));

        (HttpResponseMessage response, _) = await GetAsync(harness, "/profiles/A/B");

        Assert.Equal(HttpStatusCode.NotFound, response.StatusCode);
    }

    [Fact]
    public async Task Matches_the_name_without_regard_to_case_as_newOrder_does()
    {
        using AcmeServerHarness harness = new AcmeServerHarness().WithCertificationAuthority(
            CertificationAuthority,
            new CertificateTemplateSpec("AcmeWebServer"));

        (HttpResponseMessage response, string body) = await GetAsync(harness, "/profiles/acmewebserver");

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        Assert.Contains("<h1>AcmeWebServer</h1>", body);
    }

    [Fact]
    public async Task Answers_404_for_a_name_no_Certificate_Template_carries()
    {
        using AcmeServerHarness harness = new AcmeServerHarness().WithCertificationAuthority(
            CertificationAuthority,
            new CertificateTemplateSpec("AcmeWebServer"));

        (HttpResponseMessage response, string body) = await GetAsync(harness, "/profiles/Nothing");

        Assert.Equal(HttpStatusCode.NotFound, response.StatusCode);
        Assert.Equal("application/problem+json", response.Content.Headers.ContentType?.MediaType);
        Assert.Contains("'Nothing'", body);
    }

    [Fact]
    public async Task Answers_404_for_a_Certificate_Template_the_directory_does_not_offer()
    {
        using AcmeServerHarness harness = new AcmeServerHarness().WithCertificationAuthority(
            CertificationAuthority,
            new CertificateTemplateSpec("AcmeWebServer"),
            new CertificateTemplateSpec("Blocked") { IsOfflineTemplate = false });

        (HttpResponseMessage response, _) = await GetAsync(harness, "/profiles/Blocked");

        Assert.Equal(HttpStatusCode.NotFound, response.StatusCode);
    }

    [Fact]
    public async Task Answers_404_for_the_bare_profiles_path()
    {
        using AcmeServerHarness harness = new AcmeServerHarness().WithCertificationAuthority(
            CertificationAuthority,
            new CertificateTemplateSpec("AcmeWebServer"));

        (HttpResponseMessage response, _) = await GetAsync(harness, "/profiles/");

        Assert.Equal(HttpStatusCode.NotFound, response.StatusCode);
    }
}
