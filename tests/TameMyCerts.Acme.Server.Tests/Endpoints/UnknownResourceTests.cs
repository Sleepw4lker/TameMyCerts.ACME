using System.Net;
using TameMyCerts.Acme.Server.Tests.Harness;

namespace TameMyCerts.Acme.Server.Tests.Endpoints;

/// <summary>
/// Paths that match nothing. These are not anomalies: probing one is part of a normal, successful
/// client run, so the answer has to be an ordinary problem document.
/// </summary>
public sealed class UnknownResourceTests
{
    private const string CertificationAuthority = "CONTOSO-ISSUING-CA";
    private const string CertificateTemplate = "AcmeWebServer";
    private const string DirectoryPath = "/acme/directory";

    private static AcmeServerHarness Harness() =>
        new AcmeServerHarness().WithCertificationAuthority(
            CertificationAuthority,
            new CertificateTemplateSpec(CertificateTemplate));

    [Theory]
    [InlineData($"{DirectoryPath}{DirectoryPath}")]
    [InlineData($"{DirectoryPath}/directory")]
    public async Task The_directory_path_appended_to_itself_is_a_clean_404_and_never_a_500(string path)
    {
        // simple-acme probes a URL with the directory path appended before it trusts it. A 500
        // there reads as a broken server and stops the client before it has begun.
        using AcmeServerHarness harness = Harness();
        using HttpClient client = harness.CreateClient();

        HttpResponseMessage response = await client.GetAsync(path, TestContext.Current.CancellationToken);
        string body = await response.Content.ReadAsStringAsync(TestContext.Current.CancellationToken);

        Assert.Equal(HttpStatusCode.NotFound, response.StatusCode);
        Assert.Equal("application/problem+json", response.Content.Headers.ContentType?.MediaType);
        Assert.Contains("\"type\":\"https://docs.tamemycerts.com/acme-server/problems/resourceNotFound\"", body);
        Assert.Contains($"There is no ACME resource at '{path}'.", body);
    }

    [Fact]
    public async Task Pre_authorization_is_not_served_and_a_request_for_it_is_a_404_problem_document()
    {
        // Pre-authorization is out of scope. The directory does not advertise newAuthz (pinned
        // with the directory tests), and a client that guesses the path anyway gets the same
        // clean problem document as any other unmatched path, not a 405 or a 500.
        using AcmeServerHarness harness = Harness();
        using AcmeTestClient client = new(harness);
        await client.RegisterAsync(TestContext.Current.CancellationToken);

        AcmeResponse response = await client.PostAsync(
            AcmeServerHarness.BaseUrl + "/acme/new-authz",
            """{"identifier":{"type":"dns","value":"www.example.test"}}""",
            TestContext.Current.CancellationToken);

        Assert.Equal(HttpStatusCode.NotFound, response.StatusCode);
        Assert.Equal(
            """{"type":"https://docs.tamemycerts.com/acme-server/problems/resourceNotFound","detail":"There is no ACME resource at '/acme/new-authz'.","status":404}""",
            response.Body);
    }

    [Theory]
    [InlineData("/acme")]
    [InlineData($"/acme/{CertificationAuthority}")]
    [InlineData($"/acme/{CertificationAuthority}/{CertificateTemplate}")]
    // A dot in the last segment is the case a catch-all route constrained to ':nonfile' skips,
    // and a Certificate Template cn may contain one.
    [InlineData($"/acme/{CertificationAuthority}/Acme.Web.Server")]
    [InlineData("/robots.txt")]
    public async Task Any_other_unmatched_path_is_a_404_problem_document(string path)
    {
        using AcmeServerHarness harness = Harness();
        using HttpClient client = harness.CreateClient();

        HttpResponseMessage response = await client.GetAsync(path, TestContext.Current.CancellationToken);
        string body = await response.Content.ReadAsStringAsync(TestContext.Current.CancellationToken);

        Assert.Equal(HttpStatusCode.NotFound, response.StatusCode);
        Assert.Contains("\"type\":\"https://docs.tamemycerts.com/acme-server/problems/resourceNotFound\"", body);
    }
}
