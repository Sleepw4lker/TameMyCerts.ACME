using System.Net;
using System.Text;
using TameMyCerts.Acme.Server.Tests.Harness;

namespace TameMyCerts.Acme.Server.Tests.Endpoints;

/// <summary>
/// The nonce resource and the anti-replay behaviour every signed request depends on, asserted on
/// what a client sees: status codes, headers and the exact wording of the problem it gets.
/// </summary>
public sealed class NonceResourceTests
{
    private const string CertificationAuthority = "CONTOSO-ISSUING-CA";
    private const string CertificateTemplate = "AcmeWebServer";
    private const string DirectoryPath = $"/acme/{CertificationAuthority}/{CertificateTemplate}/directory";

    private static AcmeServerHarness Harness() =>
        new AcmeServerHarness().WithCertificationAuthority(
            CertificationAuthority,
            new CertificateTemplateSpec(CertificateTemplate));

    private static string NonceOf(HttpResponseMessage response) => response.Headers.GetValues("Replay-Nonce").Single();

    [Fact]
    public async Task HEAD_returns_200_with_a_nonce_and_no_store_caching()
    {
        using AcmeServerHarness harness = Harness();
        using HttpClient client = harness.CreateClient();

        HttpResponseMessage response = await client.SendAsync(
            new HttpRequestMessage(HttpMethod.Head, "/acme/new-nonce"),
            TestContext.Current.CancellationToken);

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        Assert.Matches("^[0-9a-f]{32}$", NonceOf(response));
        Assert.Equal("no-store", response.Headers.CacheControl?.ToString());
        Assert.Empty(await response.Content.ReadAsStringAsync(TestContext.Current.CancellationToken));
    }

    [Fact]
    public async Task GET_returns_204_with_a_nonce_and_no_store_caching()
    {
        using AcmeServerHarness harness = Harness();
        using HttpClient client = harness.CreateClient();

        HttpResponseMessage response = await client.GetAsync("/acme/new-nonce", TestContext.Current.CancellationToken);

        Assert.Equal(HttpStatusCode.NoContent, response.StatusCode);
        Assert.Matches("^[0-9a-f]{32}$", NonceOf(response));
        Assert.Equal("no-store", response.Headers.CacheControl?.ToString());
        Assert.Empty(await response.Content.ReadAsStringAsync(TestContext.Current.CancellationToken));
    }

    [Fact]
    public async Task Every_POST_response_carries_a_different_nonce()
    {
        using AcmeServerHarness harness = Harness();
        using AcmeTestClient client = new(harness);

        AcmeResponse created = await client.PostAsync(AcmeTestClient.NewAccountUrl, "{}", TestContext.Current.CancellationToken);
        AcmeResponse found = await client.PostAsync(AcmeTestClient.NewAccountUrl, "{}", TestContext.Current.CancellationToken);

        Assert.Matches("^[0-9a-f]{32}$", created.ReplayNonce!);
        Assert.Matches("^[0-9a-f]{32}$", found.ReplayNonce!);
        Assert.NotEqual(created.ReplayNonce, found.ReplayNonce);
    }

    [Fact]
    public async Task A_client_can_chain_each_POST_on_the_nonce_the_last_one_returned()
    {
        // What certbot and lego do: newNonce once, then every later request signed with the nonce
        // the previous response carried.
        using AcmeServerHarness harness = Harness();
        using AcmeTestClient client = new(harness);
        string nonce = await client.NewNonceAsync(TestContext.Current.CancellationToken);

        for (int request = 0; request < 3; request++)
        {
            string current = nonce;
            AcmeResponse response = await client.PostAsync(
                AcmeTestClient.NewAccountUrl,
                "{}",
                TestContext.Current.CancellationToken,
                builder => builder.Nonce = current);

            Assert.True(response.StatusCode is HttpStatusCode.Created or HttpStatusCode.OK, response.Body);
            nonce = response.ReplayNonce!;
        }
    }

    [Theory]
    [InlineData("GET", DirectoryPath)]
    [InlineData("GET", "/acme/directory")]
    [InlineData("HEAD", "/acme/directory")]
    [InlineData("GET", "/acme/NO-SUCH-CA/AcmeWebServer/directory")]
    [InlineData("GET", "/no/such/resource")]
    [InlineData("POST", "/no/such/resource")]
    public async Task No_nonce_is_issued_where_the_protocol_does_not_ask_for_one(string method, string path)
    {
        // Every nonce is a database row (ADR 0065). RFC 8555 asks for one on newNonce and on the
        // response to a POST to an ACME resource; the directory, a plain GET and a probe of a path
        // that is not one need none, and Boulder issues none there either.
        using AcmeServerHarness harness = Harness();
        using HttpClient client = harness.CreateClient();
        using HttpRequestMessage request = new(new HttpMethod(method), path);

        if (method == "POST")
        {
            request.Content = new StringContent("{}", Encoding.UTF8, "application/jose+json");
        }

        HttpResponseMessage response = await client.SendAsync(request, TestContext.Current.CancellationToken);

        Assert.False(response.Headers.Contains("Replay-Nonce"), $"{method} {path} answered {(int)response.StatusCode} with a nonce.");
    }

    [Fact]
    public async Task A_refused_POST_to_an_ACME_resource_carries_a_nonce()
    {
        // RFC 8555 §6.5: the server SHOULD put a nonce on an error response too. Clients take the
        // nonce from whatever response they last got, so a refusal is as good a source as newNonce.
        using AcmeServerHarness harness = Harness();
        using HttpClient client = harness.CreateClient();
        using StringContent body = new("{\"not\":\"a jws\"}", Encoding.UTF8, "application/jose+json");

        HttpResponseMessage response = await client.PostAsync("/acme/new-order", body, TestContext.Current.CancellationToken);

        Assert.Equal(HttpStatusCode.BadRequest, response.StatusCode);
        Assert.Matches("^[0-9a-f]{32}$", NonceOf(response));
    }

    [Fact]
    public async Task A_badNonce_error_carries_a_fresh_nonce_that_the_retry_can_use()
    {
        // certbot's ACME library stores the nonce of every response, error responses included,
        // and retries a badNonce with it. Without a nonce on the error, that retry has nothing to
        // sign with and the client fails where it should have recovered.
        using AcmeServerHarness harness = Harness();
        using AcmeTestClient client = new(harness);

        AcmeResponse refused = await client.PostAsync(
            AcmeTestClient.NewAccountUrl,
            "{}",
            TestContext.Current.CancellationToken,
            request => request.Nonce = "AAAAAAAAAAAAAAAAAAAAAA");
        AcmeResponse retried = await client.PostAsync(
            AcmeTestClient.NewAccountUrl,
            "{}",
            TestContext.Current.CancellationToken,
            request => request.Nonce = refused.ReplayNonce);

        Assert.Equal(HttpStatusCode.BadRequest, refused.StatusCode);
        Assert.Contains("\"type\":\"urn:ietf:params:acme:error:badNonce\"", refused.Body);
        Assert.Equal(HttpStatusCode.Created, retried.StatusCode);
    }

    [Fact]
    public async Task A_nonce_is_refused_the_second_time_with_the_wording_acme_sh_string_matches()
    {
        // acme.sh does not read the problem type. It looks for Boulder's detail text and retries
        // on that, so the detail is part of the contract and its type is not enough.
        using AcmeServerHarness harness = Harness();
        using AcmeTestClient client = new(harness);
        string nonce = await client.NewNonceAsync(TestContext.Current.CancellationToken);

        AcmeResponse first = await client.PostAsync(
            AcmeTestClient.NewAccountUrl,
            "{}",
            TestContext.Current.CancellationToken,
            request => request.Nonce = nonce);
        AcmeResponse replayed = await client.PostAsync(
            AcmeTestClient.NewAccountUrl,
            "{}",
            TestContext.Current.CancellationToken,
            request => request.Nonce = nonce);

        Assert.Equal(HttpStatusCode.Created, first.StatusCode);
        Assert.Equal(HttpStatusCode.BadRequest, replayed.StatusCode);
        Assert.Equal("application/problem+json", replayed.ContentType);
        Assert.Equal(
            $$"""{"type":"urn:ietf:params:acme:error:badNonce","detail":"JWS has an invalid anti-replay nonce: \"{{nonce}}\"","status":400}""",
            replayed.Body);
    }

    [Fact]
    public async Task A_nonce_that_was_never_issued_is_refused()
    {
        using AcmeServerHarness harness = Harness();
        using AcmeTestClient client = new(harness);

        AcmeResponse response = await client.PostAsync(
            AcmeTestClient.NewAccountUrl,
            "{}",
            TestContext.Current.CancellationToken,
            request => request.Nonce = "not-a-nonce-anyone-issued");

        Assert.Equal(HttpStatusCode.BadRequest, response.StatusCode);
        Assert.Contains("\"detail\":\"JWS has an invalid anti-replay nonce: \\\"not-a-nonce-anyone-issued\\\"\"", response.Body);
    }

    [Fact]
    public async Task A_nonce_that_is_not_base64url_is_answered_badNonce_with_a_fresh_nonce_like_boulder()
    {
        // RFC 8555 §6.5.2 says malformed; Boulder answers badNonce, which clients recover from
        // by retrying with the nonce on the response (standards-conformance.md).
        using AcmeServerHarness harness = Harness();
        using AcmeTestClient client = new(harness);

        AcmeResponse response = await client.PostAsync(
            AcmeTestClient.NewAccountUrl,
            "{}",
            TestContext.Current.CancellationToken,
            request => request.Nonce = "not base64url! +/=");

        Assert.Equal(HttpStatusCode.BadRequest, response.StatusCode);
        Assert.Contains("\"type\":\"urn:ietf:params:acme:error:badNonce\"", response.Body);
        Assert.False(string.IsNullOrEmpty(response.ReplayNonce));
    }

    [Fact]
    public async Task A_nonce_expires_after_one_hour()
    {
        using AcmeServerHarness harness = Harness();
        using AcmeTestClient client = new(harness);
        string nonce = await client.NewNonceAsync(TestContext.Current.CancellationToken);

        harness.Clock.Advance(TimeSpan.FromHours(1));
        AcmeResponse response = await client.PostAsync(
            AcmeTestClient.NewAccountUrl,
            "{}",
            TestContext.Current.CancellationToken,
            request => request.Nonce = nonce);

        Assert.Equal(HttpStatusCode.BadRequest, response.StatusCode);
        Assert.Contains("\"type\":\"urn:ietf:params:acme:error:badNonce\"", response.Body);
    }

    [Fact]
    public async Task A_nonce_is_still_good_just_short_of_one_hour()
    {
        using AcmeServerHarness harness = Harness();
        using AcmeTestClient client = new(harness);
        string nonce = await client.NewNonceAsync(TestContext.Current.CancellationToken);

        harness.Clock.Advance(TimeSpan.FromMinutes(59));
        AcmeResponse response = await client.PostAsync(
            AcmeTestClient.NewAccountUrl,
            "{}",
            TestContext.Current.CancellationToken,
            request => request.Nonce = nonce);

        Assert.Equal(HttpStatusCode.Created, response.StatusCode);
    }

    [Fact]
    public async Task A_request_without_a_nonce_is_refused_with_Boulder_wording()
    {
        using AcmeServerHarness harness = Harness();
        using AcmeTestClient client = new(harness);

        AcmeResponse response = await client.PostAsync(
            AcmeTestClient.NewAccountUrl,
            "{}",
            TestContext.Current.CancellationToken,
            request => request.Nonce = null);

        Assert.Equal(HttpStatusCode.BadRequest, response.StatusCode);
        Assert.Equal(
            """{"type":"urn:ietf:params:acme:error:badNonce","detail":"JWS has no anti-replay nonce","status":400}""",
            response.Body);
    }

    [Fact]
    public async Task A_request_that_fails_verification_does_not_use_up_its_nonce()
    {
        // The signature is checked before the nonce is consumed, so a client that fixes a broken
        // request can retry with the nonce it already holds instead of fetching another.
        using AcmeServerHarness harness = Harness();
        using AcmeTestClient client = new(harness);
        string nonce = await client.NewNonceAsync(TestContext.Current.CancellationToken);

        AcmeResponse broken = await client.PostAsync(
            AcmeTestClient.NewAccountUrl,
            "{}",
            TestContext.Current.CancellationToken,
            request =>
            {
                request.Nonce = nonce;
                request.SignWith = input => new byte[64];
            });
        AcmeResponse fixedUp = await client.PostAsync(
            AcmeTestClient.NewAccountUrl,
            "{}",
            TestContext.Current.CancellationToken,
            request => request.Nonce = nonce);

        Assert.Equal(HttpStatusCode.BadRequest, broken.StatusCode);
        Assert.Contains("\"detail\":\"JWS verification error\"", broken.Body);
        Assert.Equal(HttpStatusCode.Created, fixedUp.StatusCode);
    }
}
