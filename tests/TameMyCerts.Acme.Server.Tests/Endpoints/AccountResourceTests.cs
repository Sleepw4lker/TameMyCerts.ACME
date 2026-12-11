using System.Net;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using TameMyCerts.Acme.Domain.Accounts;
using TameMyCerts.Acme.Persistence;
using TameMyCerts.Acme.Server.Tests.Harness;

namespace TameMyCerts.Acme.Server.Tests.Endpoints;

/// <summary>
/// The Account resource: what a client gets back from the Location it was handed, and what a
/// request by <c>kid</c> is checked against.
/// </summary>
public sealed class AccountResourceTests
{
    /// <summary>The one answer a plain GET gets on the account resource and the orders list.</summary>
    public const string PlainGetRefused =
        """{"type":"urn:ietf:params:acme:error:malformed","detail":"This resource answers only a POST signed by the Account's key, as RFC 8555 section 6.3 requires. What an Account has been issued is in the ACME Server's Audit Events.","status":405}""";

    private static AcmeServerHarness Harness() =>
        new AcmeServerHarness().WithCertificationAuthority(
            "CONTOSO-ISSUING-CA",
            new CertificateTemplateSpec("AcmeWebServer"));

    [Fact]
    public async Task A_POST_as_GET_to_the_Location_returns_the_account_object()
    {
        using AcmeServerHarness harness = Harness();
        using AcmeTestClient client = new(harness);
        AcmeResponse registered = await client.RegisterAsync(
            TestContext.Current.CancellationToken,
            """{"contact":["mailto:admin@example.test"]}""");

        AcmeResponse response = await client.PostAsync(client.AccountUrl!, "", TestContext.Current.CancellationToken);

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        Assert.Equal("application/json", response.ContentType);
        Assert.Equal(registered.Body, response.Body);
        Assert.Equal($$"""{"status":"valid","orders":"{{client.AccountUrl}}/orders"}""", response.Body);
    }

    [Fact]
    public async Task A_plain_GET_is_refused_with_405_malformed_because_the_account_URL_is_in_every_proxy_log()
    {
        // RFC 8555 §6.3. Boulder's tolerance of a plain GET covers the order, authorization,
        // challenge and certificate resources, not this one, and none of the target clients
        // fetches it so. The account URL is the kid of every signed request, so every proxy and
        // access log in front holds it; with a GET it would hand out the orders list (ADR 0037).
        using AcmeServerHarness harness = Harness();
        using AcmeTestClient client = new(harness);
        await client.RegisterAsync(
            TestContext.Current.CancellationToken,
            """{"contact":["mailto:admin@example.test"]}""");

        HttpResponseMessage response = await client.Http.GetAsync(client.AccountUrl, TestContext.Current.CancellationToken);

        Assert.Equal(HttpStatusCode.MethodNotAllowed, response.StatusCode);
        Assert.Equal("application/problem+json", response.Content.Headers.ContentType?.MediaType);
        Assert.Equal("POST", Assert.Single(response.Content.Headers.Allow));
        Assert.Equal(PlainGetRefused, await response.Content.ReadAsStringAsync(TestContext.Current.CancellationToken));
    }

    [Fact]
    public async Task A_plain_GET_on_an_Account_that_does_not_exist_gets_the_same_405_so_the_URL_discloses_nothing()
    {
        using AcmeServerHarness harness = Harness();
        using HttpClient client = harness.CreateClient();

        HttpResponseMessage response = await client.GetAsync(
            "/acme/account/AAAAAAAAAAAAAAAAAAAAAA",
            TestContext.Current.CancellationToken);

        Assert.Equal(HttpStatusCode.MethodNotAllowed, response.StatusCode);
        Assert.Equal(PlainGetRefused, await response.Content.ReadAsStringAsync(TestContext.Current.CancellationToken));
    }

    [Fact]
    public async Task Refuses_a_payload_that_is_not_an_update_object()
    {
        using AcmeServerHarness harness = Harness();
        using AcmeTestClient client = new(harness);
        await client.RegisterAsync(TestContext.Current.CancellationToken);

        AcmeResponse response = await client.PostAsync(client.AccountUrl!, "[1]", TestContext.Current.CancellationToken);

        Assert.Equal(HttpStatusCode.BadRequest, response.StatusCode);
        Assert.Contains("\"type\":\"urn:ietf:params:acme:error:malformed\"", response.Body);
    }

    [Fact]
    public async Task Refuses_a_request_whose_kid_is_another_Account_than_the_one_at_the_URL()
    {
        using AcmeServerHarness harness = Harness();
        using AcmeTestClient alice = new(harness);
        using AcmeTestClient bob = new(harness);
        await alice.RegisterAsync(TestContext.Current.CancellationToken);
        await bob.RegisterAsync(TestContext.Current.CancellationToken);

        AcmeResponse response = await alice.PostAsync(bob.AccountUrl!, "", TestContext.Current.CancellationToken);

        Assert.Equal(HttpStatusCode.Forbidden, response.StatusCode);
        Assert.Equal(
            """{"type":"urn:ietf:params:acme:error:unauthorized","detail":"The Account in 'kid' is not the Account at this URL.","status":403}""",
            response.Body);
    }

    [Fact]
    public async Task Refuses_a_kid_that_names_no_Account_with_accountDoesNotExist()
    {
        // The client never registered, so its key signs for no Account: there is no key to verify
        // against, and the answer cannot wait for the signature.
        using AcmeServerHarness harness = Harness();
        using AcmeTestClient client = new(harness);
        client.AccountUrl = AcmeServerHarness.BaseUrl + "/acme/account/AAAAAAAAAAAAAAAAAAAAAA";

        AcmeResponse response = await client.PostAsync(client.AccountUrl, "", TestContext.Current.CancellationToken);

        Assert.Equal(HttpStatusCode.BadRequest, response.StatusCode);
        Assert.Equal(
            """{"type":"urn:ietf:params:acme:error:accountDoesNotExist","detail":"No Account exists at 'https://acme.example.test/acme/account/AAAAAAAAAAAAAAAAAAAAAA'.","status":400}""",
            response.Body);
    }

    [Theory]
    [InlineData("https://other.example.test/acme/account/AAAAAAAAAAAAAAAAAAAAAA")]
    [InlineData("https://acme.example.test/acme/account/")]
    [InlineData("https://acme.example.test/acme/account/AAAAAAAAAAAA/orders")]
    [InlineData("AAAAAAAAAAAAAAAAAAAAAA")]
    public async Task Refuses_a_kid_that_is_not_an_account_URL_of_this_ACME_Server(string kid)
    {
        using AcmeServerHarness harness = Harness();
        using AcmeTestClient client = new(harness);
        await client.RegisterAsync(TestContext.Current.CancellationToken);
        string accountUrl = client.AccountUrl!;

        AcmeResponse response = await client.PostAsync(
            accountUrl,
            "",
            TestContext.Current.CancellationToken,
            request => request.Kid = kid);

        Assert.Equal(HttpStatusCode.BadRequest, response.StatusCode);
        Assert.Equal(
            $$"""{"type":"urn:ietf:params:acme:error:malformed","detail":"'kid' ('{{kid}}') is not an account URL of this ACME Server.","status":400}""",
            response.Body);
    }

    [Fact]
    public async Task Refuses_a_request_that_embeds_its_key_where_the_Account_must_be_named()
    {
        using AcmeServerHarness harness = Harness();
        using AcmeTestClient client = new(harness);
        await client.RegisterAsync(TestContext.Current.CancellationToken);

        AcmeResponse response = await client.PostAsync(
            client.AccountUrl!,
            "",
            TestContext.Current.CancellationToken,
            request =>
            {
                request.Kid = null;
                request.JwkJson = client.Key.Jwk;
            });

        Assert.Equal(HttpStatusCode.BadRequest, response.StatusCode);
        Assert.Contains("\"detail\":\"This resource takes the Account's URL in 'kid'; 'jwk' is for registering a key.\"", response.Body);
    }

    [Fact]
    public async Task Refuses_a_request_signed_by_a_key_that_is_not_the_Account_key()
    {
        using AcmeServerHarness harness = Harness();
        using AcmeTestClient client = new(harness);
        using var otherKey = AcmeSigningKey.Es256();
        await client.RegisterAsync(TestContext.Current.CancellationToken);

        AcmeResponse response = await client.PostAsync(
            client.AccountUrl!,
            "",
            TestContext.Current.CancellationToken,
            request => request.SignWith = otherKey.Sign);

        Assert.Equal(HttpStatusCode.BadRequest, response.StatusCode);
        Assert.Equal(
            """{"type":"urn:ietf:params:acme:error:malformed","detail":"JWS verification error","status":400}""",
            response.Body);
    }

    [Theory]
    [InlineData(null)]
    [InlineData(AccountStatus.Deactivated)]
    [InlineData(AccountStatus.Revoked)]
    public async Task A_forged_request_gets_the_same_answer_for_a_live_and_a_no_longer_valid_Account(AccountStatus? status)
    {
        // The status is checked after the signature, so a caller holding only the URL cannot tell
        // a live Account from a deactivated one (ADR 0071).
        using AcmeServerHarness harness = Harness();
        using AcmeTestClient client = new(harness);
        using var otherKey = AcmeSigningKey.Es256();
        await client.RegisterAsync(TestContext.Current.CancellationToken);

        if (status is { } arranged)
        {
            await SetStatusAsync(harness, arranged);
        }

        AcmeResponse response = await client.PostAsync(
            client.AccountUrl!,
            "",
            TestContext.Current.CancellationToken,
            request => request.SignWith = otherKey.Sign);

        Assert.Equal(HttpStatusCode.BadRequest, response.StatusCode);
        Assert.Equal(
            """{"type":"urn:ietf:params:acme:error:malformed","detail":"JWS verification error","status":400}""",
            response.Body);
    }

    private static async Task SetStatusAsync(AcmeServerHarness harness, AccountStatus status)
    {
        await using AsyncServiceScope scope = harness.Services.CreateAsyncScope();
        AcmeDbContext database = scope.ServiceProvider.GetRequiredService<AcmeDbContext>();
        Account account = await database.Accounts.SingleAsync(TestContext.Current.CancellationToken);
        account.Status = status;
        await database.SaveChangesAsync(TestContext.Current.CancellationToken);
    }
}
