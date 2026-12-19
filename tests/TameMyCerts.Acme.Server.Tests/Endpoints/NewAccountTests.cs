using System.Net;
using System.Text.RegularExpressions;
using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Diagnostics;
using Microsoft.Extensions.DependencyInjection;
using TameMyCerts.Acme.Domain;
using TameMyCerts.Acme.Domain.Accounts;
using TameMyCerts.Acme.Domain.Auditing;
using TameMyCerts.Acme.Domain.Tests.Accounts;
using TameMyCerts.Acme.Persistence;
using TameMyCerts.Acme.Server.Tests.Harness;

namespace TameMyCerts.Acme.Server.Tests.Endpoints;

/// <summary>
/// Account registration (RFC 8555 §7.3), asserted on the raw response: the Location a client
/// keeps forever, and the account object it parses.
/// </summary>
public sealed partial class NewAccountTests
{
    private const string CertificationAuthority = "CONTOSO-ISSUING-CA";
    private const string CertificateTemplate = "AcmeWebServer";

    [GeneratedRegex("^https://acme\\.example\\.test/acme/account/[0-9a-f]{32}$")]
    private static partial Regex AccountUrl();

    private static AcmeServerHarness Harness() =>
        new AcmeServerHarness().WithCertificationAuthority(
            CertificationAuthority,
            new CertificateTemplateSpec(CertificateTemplate));

    [Fact]
    public async Task Registers_a_key_with_201_a_Location_and_the_account_object()
    {
        // The exact body also pins the compact, single-line form: acme.sh reads response bodies
        // with line-oriented regular expressions.
        using AcmeServerHarness harness = Harness();
        using AcmeTestClient client = new(harness);

        AcmeResponse response = await client.RegisterAsync(
            TestContext.Current.CancellationToken,
            """{"termsOfServiceAgreed":true,"contact":["mailto:admin@example.test"]}""");

        Assert.Equal(HttpStatusCode.Created, response.StatusCode);
        Assert.Equal("application/json", response.ContentType);
        Assert.Matches(AccountUrl(), response.Location!);
        Assert.Equal(
            $$"""{"status":"valid","orders":"{{response.Location}}/orders"}""",
            response.Body);
    }

    [Fact]
    public async Task Registers_with_no_members_at_all()
    {
        using AcmeServerHarness harness = Harness();
        using AcmeTestClient client = new(harness);

        AcmeResponse response = await client.RegisterAsync(TestContext.Current.CancellationToken, "{}");

        Assert.Equal(HttpStatusCode.Created, response.StatusCode);
        Assert.Equal($$"""{"status":"valid","orders":"{{response.Location}}/orders"}""", response.Body);
    }

    [Fact]
    public async Task Refuses_an_empty_payload_as_a_POST_as_GET_instead_of_registering_it_as_an_empty_object()
    {
        using AcmeServerHarness harness = Harness();
        using AcmeTestClient client = new(harness);

        AcmeResponse response = await client.RegisterAsync(TestContext.Current.CancellationToken, "");

        Assert.Equal(HttpStatusCode.BadRequest, response.StatusCode);
        Assert.Contains("urn:ietf:params:acme:error:malformed", response.Body);
        Assert.Contains("POST-as-GET", response.Body);
        Assert.Null(response.Location);
    }

    [Fact]
    public async Task Registering_the_same_key_again_returns_200_and_the_same_permanent_Location()
    {
        // certbot writes the account URL to disk on registration and replays it verbatim as kid for
        // the life of the key. The Location therefore has to be the same on every registration, and
        // must never be re-derived from anything that could change.
        using AcmeServerHarness harness = Harness();
        using AcmeTestClient client = new(harness);
        AcmeResponse first = await client.RegisterAsync(TestContext.Current.CancellationToken);
        client.AccountUrl = null;

        AcmeResponse second = await client.RegisterAsync(TestContext.Current.CancellationToken);

        Assert.Equal(HttpStatusCode.OK, second.StatusCode);
        Assert.Equal(first.Location, second.Location);
        Assert.Equal(first.Body, second.Body);
    }

    [Fact]
    public async Task A_registration_that_loses_the_race_at_the_insert_is_answered_200_with_the_winner_s_Account_and_audits_nothing()
    {
        // RFC 8555 §7.3: another request registered the key after this one looked and before it
        // inserted, so the unique index refused this insert. The Account exists, and this request
        // created nothing: it gets the existing-Account answer, and the AccountCreated Audit Event
        // is the winner's to write (#826).
        RegisteredMeanwhile meanwhile = new(_ => { });
        using AcmeServerHarness harness = Harness().WithDatabaseInterceptor(meanwhile);
        meanwhile.Harness = harness;
        using AcmeTestClient client = new(harness);

        AcmeResponse response = await client.RegisterAsync(TestContext.Current.CancellationToken);

        Assert.NotNull(meanwhile.WinnerId);
        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        Assert.Equal($"https://acme.example.test/acme/account/{meanwhile.WinnerId}", response.Location);
        Assert.Equal($$"""{"status":"valid","orders":"{{response.Location}}/orders"}""", response.Body);
        Assert.Empty(harness.AuditSink.Of(AuditEvents.AccountCreated));
    }

    [Fact]
    public async Task A_registration_that_loses_the_race_to_an_Account_no_longer_valid_is_refused_as_an_existing_one_is()
    {
        // The existing-Account answer, status check included: the winner is gone by the time the
        // loser looks, so the loser is told so rather than handed its URL.
        RegisteredMeanwhile meanwhile = new(winner => winner.Deactivate());
        using AcmeServerHarness harness = Harness().WithDatabaseInterceptor(meanwhile);
        meanwhile.Harness = harness;
        using AcmeTestClient client = new(harness);

        AcmeResponse response = await client.RegisterAsync(TestContext.Current.CancellationToken);

        Assert.NotNull(meanwhile.WinnerId);
        Assert.Equal(HttpStatusCode.Forbidden, response.StatusCode);
        Assert.Equal(
            """{"type":"urn:ietf:params:acme:error:unauthorized","detail":"An Account exists for this key but is deactivated. Register with another key.","status":403}""",
            response.Body);
        Assert.Null(response.Location);
        Assert.Empty(harness.AuditSink.Of(AuditEvents.AccountCreated));
    }

    /// <summary>
    /// Once, just before the request saves the Account it is creating, registers the same key from
    /// a scope of its own, shaped by <paramref name="shape"/>: another request that looked, found
    /// nothing and inserted first.
    /// </summary>
    private sealed class RegisteredMeanwhile(Action<Account> shape) : SaveChangesInterceptor
    {
        public AcmeServerHarness? Harness { get; set; }

        public string? WinnerId { get; private set; }

        public override async ValueTask<InterceptionResult<int>> SavingChangesAsync(
            DbContextEventData eventData,
            InterceptionResult<int> result,
            CancellationToken cancellationToken = default)
        {
            Account? creating = eventData.Context!.ChangeTracker.Entries<Account>()
                .Where(entry => entry.State == EntityState.Added)
                .Select(entry => entry.Entity)
                .FirstOrDefault();

            if (WinnerId is null && creating is not null)
            {
                Account winner = new()
                {
                    Id = OpaqueIdentifier.New(),
                    Thumbprint = creating.Thumbprint,
                    PublicKey = creating.PublicKey,
                    TermsOfServiceAgreed = creating.TermsOfServiceAgreed,
                    CreatedAtUtc = creating.CreatedAtUtc,
                    LastSeenAtUtc = creating.LastSeenAtUtc,
                };
                shape(winner);
                WinnerId = winner.Id;
                await using AsyncServiceScope scope = Harness!.Services.CreateAsyncScope();
                AcmeDbContext theirs = scope.ServiceProvider.GetRequiredService<AcmeDbContext>();
                theirs.Accounts.Add(winner);
                await theirs.SaveChangesAsync(cancellationToken);
            }

            return result;
        }
    }

    [Fact]
    public async Task Only_return_existing_finds_a_registered_key()
    {
        using AcmeServerHarness harness = Harness();
        using AcmeTestClient client = new(harness);
        AcmeResponse registered = await client.RegisterAsync(TestContext.Current.CancellationToken);
        client.AccountUrl = null;

        AcmeResponse found = await client.PostAsync(
            AcmeTestClient.NewAccountUrl,
            """{"onlyReturnExisting":true}""",
            TestContext.Current.CancellationToken);

        Assert.Equal(HttpStatusCode.OK, found.StatusCode);
        Assert.Equal(registered.Location, found.Location);
    }

    [Fact]
    public async Task Only_return_existing_refuses_an_unregistered_key_with_accountDoesNotExist()
    {
        using AcmeServerHarness harness = Harness();
        using AcmeTestClient client = new(harness);

        AcmeResponse response = await client.PostAsync(
            AcmeTestClient.NewAccountUrl,
            """{"onlyReturnExisting":true}""",
            TestContext.Current.CancellationToken);

        Assert.Equal(HttpStatusCode.BadRequest, response.StatusCode);
        Assert.Equal("application/problem+json", response.ContentType);
        Assert.Equal(
            """{"type":"urn:ietf:params:acme:error:accountDoesNotExist","detail":"No Account is registered for this key. Register without onlyReturnExisting to create one.","status":400}""",
            response.Body);
        Assert.Null(response.Location);
    }

    [Fact]
    public async Task An_Account_is_global_to_the_ACME_Server_and_shared_by_every_Certification_Authority()
    {
        // ADR 0050: there is one directory, so one key gets one Account and one account URL
        // whichever Certification Authority later issues for it, and onlyReturnExisting answers
        // the same whoever asks.
        using AcmeServerHarness harness = new AcmeServerHarness()
            .WithCertificationAuthority(CertificationAuthority, new CertificateTemplateSpec(CertificateTemplate))
            .WithCertificationAuthority("FABRIKAM-ISSUING-CA", new CertificateTemplateSpec("FabrikamWebServer"));
        using AcmeTestClient client = new(harness);

        AcmeResponse registered = await client.RegisterAsync(TestContext.Current.CancellationToken);
        client.AccountUrl = null;
        AcmeResponse again = await client.PostAsync(
            AcmeTestClient.NewAccountUrl,
            """{"onlyReturnExisting":true}""",
            TestContext.Current.CancellationToken);

        Assert.Equal(HttpStatusCode.Created, registered.StatusCode);
        Assert.Equal(HttpStatusCode.OK, again.StatusCode);
        Assert.Equal(registered.Location, again.Location);
    }

    [Theory]
    [InlineData("RS256")]
    [InlineData("ES256")]
    [InlineData("ES384")]
    [InlineData("ES512")]
    public async Task Accepts_each_supported_algorithm(string algorithm)
    {
        using AcmeServerHarness harness = Harness();
        using AcmeTestClient client = new(harness, AcmeSigningKey.For(algorithm));

        AcmeResponse response = await client.RegisterAsync(TestContext.Current.CancellationToken);

        Assert.Equal(HttpStatusCode.Created, response.StatusCode);
    }

    [Theory]
    [InlineData("none")]
    [InlineData("HS256")]
    [InlineData("PS256")]
    [InlineData("RS512")]
    [InlineData("EdDSA")]
    [InlineData("es256")]
    public async Task Rejects_any_other_algorithm_with_badSignatureAlgorithm_which_simple_acme_falls_back_on(
        string algorithm)
    {
        // simple-acme treats badSignatureAlgorithm as the signal to try another key type. Any other
        // problem type on this path reads as a broken server and stops the client.
        using AcmeServerHarness harness = Harness();
        using AcmeTestClient client = new(harness);

        AcmeResponse response = await client.PostAsync(
            AcmeTestClient.NewAccountUrl,
            "{}",
            TestContext.Current.CancellationToken,
            request => request.Algorithm = algorithm);

        Assert.Equal(HttpStatusCode.BadRequest, response.StatusCode);
        Assert.Equal(
            $$"""{"type":"urn:ietf:params:acme:error:badSignatureAlgorithm","detail":"JWS signature algorithm '{{algorithm}}' is not supported.","status":400,"algorithms":["RS256","ES256","ES384","ES512","ML-DSA-44","ML-DSA-65","ML-DSA-87"]}""",
            response.Body);
    }
    [Fact]
    public async Task Rejects_a_missing_algorithm_with_badSignatureAlgorithm()
    {
        using AcmeServerHarness harness = Harness();
        using AcmeTestClient client = new(harness);

        AcmeResponse response = await client.PostAsync(
            AcmeTestClient.NewAccountUrl,
            "{}",
            TestContext.Current.CancellationToken,
            request => request.Algorithm = null);

        Assert.Equal(HttpStatusCode.BadRequest, response.StatusCode);
        Assert.Contains("\"type\":\"urn:ietf:params:acme:error:badSignatureAlgorithm\"", response.Body);
        Assert.Contains("\"detail\":\"The JWS protected header has no 'alg'.\"", response.Body);
        Assert.Contains("\"algorithms\":[\"RS256\",\"ES256\",\"ES384\",\"ES512\",\"ML-DSA-44\",\"ML-DSA-65\",\"ML-DSA-87\"]", response.Body);
    }

    [Theory]
    [InlineData("ES256", "ES384")]
    [InlineData("RS256", "ES256")]
    [InlineData("ES512", "RS256")]
    public async Task Rejects_an_algorithm_that_does_not_fit_the_key(string keyAlgorithm, string claimedAlgorithm)
    {
        using AcmeServerHarness harness = Harness();
        using AcmeTestClient client = new(harness, AcmeSigningKey.For(keyAlgorithm));

        AcmeResponse response = await client.PostAsync(
            AcmeTestClient.NewAccountUrl,
            "{}",
            TestContext.Current.CancellationToken,
            request => request.Algorithm = claimedAlgorithm);

        Assert.Equal(HttpStatusCode.BadRequest, response.StatusCode);
        Assert.Equal(
            $$"""{"type":"urn:ietf:params:acme:error:badSignatureAlgorithm","detail":"JWS signature algorithm '{{claimedAlgorithm}}' does not match the key; use '{{keyAlgorithm}}'.","status":400,"algorithms":["RS256","ES256","ES384","ES512","ML-DSA-44","ML-DSA-65","ML-DSA-87"]}""",
            response.Body);
    }

    [Theory]
    [InlineData("""{"kty":"oct","k":"AQAB"}""", "Key type 'oct' is not supported; use an RSA, EC or AKP (ML-DSA) key.")]
    [InlineData("""{"kty":"RSA","n":"AQAB","e":"AQAB"}""", "RSA keys must be at least 2048 bits.")]
    [InlineData("\"not an object\"", "The JWK is not a JSON object.")]
    public async Task Rejects_a_key_that_cannot_be_an_Account_key_with_badPublicKey(string jwk, string detail)
    {
        using AcmeServerHarness harness = Harness();
        using AcmeTestClient client = new(harness);

        AcmeResponse response = await client.PostAsync(
            AcmeTestClient.NewAccountUrl,
            "{}",
            TestContext.Current.CancellationToken,
            request => request.JwkJson = jwk);

        Assert.Equal(HttpStatusCode.BadRequest, response.StatusCode);
        Assert.Equal(
            $$"""{"type":"urn:ietf:params:acme:error:badPublicKey","detail":"{{detail}}","status":400}""",
            response.Body);
    }

    [Fact]
    public async Task Refuses_an_RSA_key_whose_primes_are_close_enough_for_Fermat_s_method_with_badPublicKey()
    {
        using AcmeServerHarness harness = Harness();
        using AcmeTestClient client = new(harness);

        AcmeResponse response = await client.PostAsync(
            AcmeTestClient.NewAccountUrl,
            "{}",
            TestContext.Current.CancellationToken,
            request => request.JwkJson = WeakRsaKeys.Jwk(WeakRsaKeys.FermatWeak()));

        Assert.Equal(HttpStatusCode.BadRequest, response.StatusCode);
        Assert.Equal(
            """{"type":"urn:ietf:params:acme:error:badPublicKey","detail":"The Account key's modulus has two prime factors close enough together to be found by Fermat's method; generate a new key.","status":400}""",
            response.Body);
    }

    [Fact]
    public async Task Refuses_an_RSA_key_with_a_small_prime_factor_with_badPublicKey()
    {
        using AcmeServerHarness harness = Harness();
        using AcmeTestClient client = new(harness);

        AcmeResponse response = await client.PostAsync(
            AcmeTestClient.NewAccountUrl,
            "{}",
            TestContext.Current.CancellationToken,
            request => request.JwkJson = WeakRsaKeys.Jwk(WeakRsaKeys.ModulusWithFactor(3)));

        Assert.Equal(HttpStatusCode.BadRequest, response.StatusCode);
        Assert.Equal(
            """{"type":"urn:ietf:params:acme:error:badPublicKey","detail":"The Account key's modulus has the small prime factor 3; generate a new key.","status":400}""",
            response.Body);
    }

    [Theory]
    [InlineData(2047, "AQAB", "RSA keys must be at least 2048 bits.")]
    [InlineData(2048, "Aw", "The RSA public exponent must be at least 65537.")]
    public async Task Refuses_an_RSA_key_below_the_Account_key_floors_with_badPublicKey_and_creates_no_Account(
        int modulusBits,
        string exponent,
        string detail)
    {
        // A 2047-bit modulus takes as many octets as a 2048-bit one; e = 3 is a real key, but not an Account key.
        using AcmeServerHarness harness = Harness();
        using AcmeTestClient client = new(harness);
        string before = await DatabaseState.OfAsync(harness, TestContext.Current.CancellationToken);

        AcmeResponse response = await client.PostAsync(
            AcmeTestClient.NewAccountUrl,
            "{}",
            TestContext.Current.CancellationToken,
            request => request.JwkJson = WeakRsaKeys.Jwk(WeakRsaKeys.ModulusOfBits(modulusBits), exponent));

        Assert.Equal(HttpStatusCode.BadRequest, response.StatusCode);
        Assert.Equal(
            $$"""{"type":"urn:ietf:params:acme:error:badPublicKey","detail":"{{detail}}","status":400}""",
            response.Body);
        Assert.Equal(before, await DatabaseState.OfAsync(harness, TestContext.Current.CancellationToken));
    }

    [Fact]
    public async Task Refuses_a_registration_that_names_an_Account_by_kid_instead_of_carrying_its_key()
    {
        using AcmeServerHarness harness = Harness();
        using AcmeTestClient client = new(harness);
        await client.RegisterAsync(TestContext.Current.CancellationToken);

        AcmeResponse response = await client.PostAsync(
            AcmeTestClient.NewAccountUrl,
            "{}",
            TestContext.Current.CancellationToken);

        Assert.Equal(HttpStatusCode.BadRequest, response.StatusCode);
        Assert.Contains("\"type\":\"urn:ietf:params:acme:error:malformed\"", response.Body);
        Assert.Contains("takes the signing key in 'jwk'", response.Body);
    }

    [Theory]
    [InlineData("not json")]
    [InlineData("null")]
    [InlineData("[]")]
    [InlineData("""{"termsOfServiceAgreed":"yes"}""")]
    public async Task Refuses_a_payload_that_is_not_a_registration_object(string payload)
    {
        using AcmeServerHarness harness = Harness();
        using AcmeTestClient client = new(harness);

        AcmeResponse response = await client.PostAsync(
            AcmeTestClient.NewAccountUrl,
            payload,
            TestContext.Current.CancellationToken);

        Assert.Equal(HttpStatusCode.BadRequest, response.StatusCode);
        Assert.Equal(
            """{"type":"urn:ietf:params:acme:error:malformed","detail":"The request payload is not the JSON object this resource takes.","status":400}""",
            response.Body);
    }
}
