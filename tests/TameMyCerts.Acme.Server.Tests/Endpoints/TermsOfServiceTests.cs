using System.Net;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using TameMyCerts.Acme.Domain.Accounts;
using TameMyCerts.Acme.Persistence;
using TameMyCerts.Acme.Server.Tests.Harness;

namespace TameMyCerts.Acme.Server.Tests.Endpoints;

/// <summary>
/// A deployment that names its Terms of Service (RFC 8555 §7.3): the directory carries the URL,
/// an Account is only created for a client that agrees, and every Account response links the
/// terms as Boulder does. A deployment that names none behaves as if the section did not exist.
/// </summary>
public sealed class TermsOfServiceTests
{
    private const string TermsOfServiceUrl = "https://pki.example.test/acme/terms.html";
    private const string DirectoryPath = "/acme/directory";

    private static AcmeServerHarness Harness(string? termsOfServiceUrl = TermsOfServiceUrl)
    {
        AcmeServerHarness harness = new AcmeServerHarness().WithCertificationAuthority(
            "CONTOSO-ISSUING-CA",
            new CertificateTemplateSpec("AcmeWebServer") { DisplayName = "ACME Web Server" });

        return termsOfServiceUrl is null ? harness : harness.WithSetting("Acme:TermsOfServiceUrl", termsOfServiceUrl);
    }

    [Fact]
    public async Task The_directory_names_the_Terms_of_Service_before_the_profiles_as_Boulder_does()
    {
        using AcmeServerHarness harness = Harness();
        using HttpClient client = harness.CreateClient();

        string body = await client.GetStringAsync(DirectoryPath, TestContext.Current.CancellationToken);

        Assert.EndsWith(
            """"meta":{"termsOfService":"https://pki.example.test/acme/terms.html","profiles":{"AcmeWebServer":"https://acme.example.test/profiles/AcmeWebServer"}}}"""",
            body);
    }

    [Fact]
    public async Task A_plain_http_URL_is_accepted_for_a_document_served_inside_the_network()
    {
        // An intranet page without TLS is a legitimate place for the terms; only the schemes a
        // client's user can follow are accepted, and http is one of them.
        using AcmeServerHarness harness = Harness("http://pki.example.test/acme/terms.html");
        using HttpClient client = harness.CreateClient();

        string body = await client.GetStringAsync(DirectoryPath, TestContext.Current.CancellationToken);

        Assert.Contains(""""termsOfService":"http://pki.example.test/acme/terms.html"""", body);
    }

    [Fact]
    public async Task The_directory_carries_no_termsOfService_member_when_the_deployment_names_none()
    {
        // Absent rather than null: a meta with null members has broken certbot in the wild.
        using AcmeServerHarness harness = Harness(termsOfServiceUrl: null);
        using HttpClient client = harness.CreateClient();

        string body = await client.GetStringAsync(DirectoryPath, TestContext.Current.CancellationToken);

        Assert.DoesNotContain("termsOfService", body);
        Assert.EndsWith(""""meta":{"profiles":{"AcmeWebServer":"https://acme.example.test/profiles/AcmeWebServer"}}}"""", body);
    }

    [Fact]
    public async Task Registering_without_agreeing_is_refused_with_malformed_naming_the_terms()
    {
        // RFC 8555 §7.3: the server MUST reject a newAccount without termsOfServiceAgreed true.
        // 400 malformed is Boulder's answer (ADR 0048); the detail is for the client's user, who is
        // the one that has to read the terms.
        using AcmeServerHarness harness = Harness();
        using AcmeTestClient client = new(harness);

        AcmeResponse response = await client.RegisterAsync(
            TestContext.Current.CancellationToken,
            """{"contact":["mailto:admin@example.test"]}""");

        Assert.Equal(HttpStatusCode.BadRequest, response.StatusCode);
        Assert.Equal("application/problem+json", response.ContentType);
        Assert.Equal(
            """{"type":"urn:ietf:params:acme:error:malformed","detail":"This ACME Server has Terms of Service at https://pki.example.test/acme/terms.html. Agree to them by setting termsOfServiceAgreed to true in the newAccount request; every ACME client has a switch for it.","status":400}""",
            response.Body);
        Assert.Null(response.Location);
    }

    [Fact]
    public async Task Registering_with_termsOfServiceAgreed_false_is_refused_the_same_way()
    {
        using AcmeServerHarness harness = Harness();
        using AcmeTestClient client = new(harness);

        AcmeResponse response = await client.RegisterAsync(
            TestContext.Current.CancellationToken,
            """{"termsOfServiceAgreed":false}""");

        Assert.Equal(HttpStatusCode.BadRequest, response.StatusCode);
        Assert.Contains("urn:ietf:params:acme:error:malformed", response.Body);
    }

    [Fact]
    public async Task Registering_with_agreement_creates_the_Account_and_links_the_terms()
    {
        using AcmeServerHarness harness = Harness();
        using AcmeTestClient client = new(harness);

        AcmeResponse response = await client.RegisterAsync(TestContext.Current.CancellationToken);

        Assert.Equal(HttpStatusCode.Created, response.StatusCode);
        Assert.Contains($"<{TermsOfServiceUrl}>;rel=\"terms-of-service\"", response.Links);
    }

    [Theory]
    [InlineData(TermsOfServiceUrl, """{"termsOfServiceAgreed":true}""", true)]
    [InlineData(null, """{"termsOfServiceAgreed":true}""", true)]
    [InlineData(null, """{"termsOfServiceAgreed":false}""", false)]
    [InlineData(null, "{}", false)]
    public async Task The_Account_records_whether_the_client_agreed_to_the_terms_as_it_was_sent(
        string? termsOfServiceUrl,
        string payload,
        bool agreed)
    {
        // What the client sent is the only record of its consent, kept whether or not the
        // deployment names terms.
        using AcmeServerHarness harness = Harness(termsOfServiceUrl);
        using AcmeTestClient client = new(harness);
        AcmeResponse registered = await client.RegisterAsync(TestContext.Current.CancellationToken, payload);
        Assert.Equal(HttpStatusCode.Created, registered.StatusCode);

        await using AsyncServiceScope scope = harness.Services.CreateAsyncScope();
        Account account = await scope.ServiceProvider.GetRequiredService<AcmeDbContext>().Accounts
            .SingleAsync(TestContext.Current.CancellationToken);

        Assert.Equal(agreed, account.TermsOfServiceAgreed);
    }

    [Fact]
    public async Task A_registered_key_gets_its_Account_back_whatever_it_says_about_the_terms()
    {
        // Only creation is refused: the Account exists, and RFC 8555 §7.3 returns an existing
        // Account as it is, whatever the request carried. A client that agreed once and does not
        // repeat it on a later registration — certbot replays a bare request — keeps working.
        using AcmeServerHarness harness = Harness();
        using AcmeTestClient client = new(harness);
        AcmeResponse registered = await client.RegisterAsync(TestContext.Current.CancellationToken);
        client.AccountUrl = null;

        AcmeResponse again = await client.RegisterAsync(TestContext.Current.CancellationToken, "{}");

        Assert.Equal(HttpStatusCode.OK, again.StatusCode);
        Assert.Equal(registered.Location, again.Location);
        Assert.Contains($"<{TermsOfServiceUrl}>;rel=\"terms-of-service\"", again.Links);
    }

    [Fact]
    public async Task Only_return_existing_is_a_question_and_needs_no_agreement()
    {
        // An existing-only lookup for an unregistered key is answered as before, accountDoesNotExist,
        // not as a missing agreement: the client is asking, not registering.
        using AcmeServerHarness harness = Harness();
        using AcmeTestClient client = new(harness);

        AcmeResponse response = await client.PostAsync(
            AcmeTestClient.NewAccountUrl,
            """{"onlyReturnExisting":true}""",
            TestContext.Current.CancellationToken);

        Assert.Equal(HttpStatusCode.BadRequest, response.StatusCode);
        Assert.Contains("urn:ietf:params:acme:error:accountDoesNotExist", response.Body);
    }

    [Fact]
    public async Task The_account_resource_links_the_terms_as_Boulder_does()
    {
        using AcmeServerHarness harness = Harness();
        using AcmeTestClient client = new(harness);
        await client.RegisterAsync(TestContext.Current.CancellationToken);

        AcmeResponse response = await client.PostAsync(client.AccountUrl!, "", TestContext.Current.CancellationToken);

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        Assert.Contains($"<{TermsOfServiceUrl}>;rel=\"terms-of-service\"", response.Links);
    }

    [Fact]
    public async Task No_Account_response_carries_a_terms_of_service_link_when_the_deployment_names_none()
    {
        using AcmeServerHarness harness = Harness(termsOfServiceUrl: null);
        using AcmeTestClient client = new(harness);

        AcmeResponse registered = await client.RegisterAsync(TestContext.Current.CancellationToken, "{}");
        AcmeResponse fetched = await client.PostAsync(client.AccountUrl!, "", TestContext.Current.CancellationToken);

        Assert.Equal(HttpStatusCode.Created, registered.StatusCode);
        Assert.Equal([AcmeTestClient.IndexLink], registered.Links);
        Assert.Equal([AcmeTestClient.IndexLink], fetched.Links);
    }
}
