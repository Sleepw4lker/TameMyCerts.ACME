using System.Buffers.Text;
using System.Net;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Text.Json.Nodes;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using TameMyCerts.Acme.Persistence;
using TameMyCerts.Acme.Server.Tests.Harness;

namespace TameMyCerts.Acme.Server.Tests.Protocol;

/// <summary>
/// Attacks on the signature algorithm and on the binding of key to Account (RFC 8555 §6.2), sent
/// where they aim: at the <c>kid</c> path, where the key is the one stored for the Account, as well
/// as at newAccount and the inner JWS of a key rollover, where it is embedded. Each refusal is the
/// exact problem document, leaves no trace in the database, does not count as a sign of life of the
/// Account named, and, where the request's own JWS is refused, leaves its nonce unspent.
/// </summary>
public sealed class KidPathRefusalTests
{
    private const string AllAlgorithms = "\"algorithms\":[\"RS256\",\"ES256\",\"ES384\",\"ES512\",\"ML-DSA-44\",\"ML-DSA-65\",\"ML-DSA-87\"]";

    private const string NotBoth =
        """{"type":"urn:ietf:params:acme:error:malformed","detail":"The JWS protected header must carry either 'jwk' or 'kid', not both.","status":400}""";

    private const string VerificationError =
        """{"type":"urn:ietf:params:acme:error:malformed","detail":"JWS verification error","status":400}""";

    private const string RevokeCertUrl = AcmeServerHarness.BaseUrl + "/acme/revoke-cert";

    private const string OrderPayload = """{"identifiers":[{"type":"dns","value":"www.example.test"}]}""";

    /// <summary>Longer than the once-a-day write of when an Account was last seen, so a sign of life would show.</summary>
    private static readonly TimeSpan s_laterThanTheNextSignOfLife = TimeSpan.FromDays(2);

    public enum Refusal
    {
        /// <summary><c>alg: none</c> with an empty signature.</summary>
        AlgorithmNone,

        /// <summary>HS256 keyed with the public key as its canonical JWK: the classic algorithm confusion.</summary>
        HmacKeyedWithCanonicalJwk,

        /// <summary>HS256 keyed with the public key's SubjectPublicKeyInfo DER.</summary>
        HmacKeyedWithSubjectPublicKeyInfo,

        /// <summary>An ES256 key that claims ES384.</summary>
        Es256KeyClaimingEs384,

        /// <summary>An ES256 key that claims RS256.</summary>
        Es256KeyClaimingRs256,

        /// <summary>An RS256 key that claims ES256.</summary>
        Rs256KeyClaimingEs256,

        /// <summary>The header carries both <c>jwk</c> and <c>kid</c>.</summary>
        JwkAndKid,
    }

    public enum Resource
    {
        NewOrder,
        AccountUpdate,
        AccountDeactivation,
        KeyChange,
        RevokeCert,
    }

    private static AcmeServerHarness Harness() =>
        new AcmeServerHarness().WithCertificationAuthority(
            "CONTOSO-ISSUING-CA",
            new CertificateTemplateSpec("AcmeWebServer"));

    [Theory]
    [InlineData(Refusal.AlgorithmNone)]
    [InlineData(Refusal.HmacKeyedWithCanonicalJwk)]
    [InlineData(Refusal.HmacKeyedWithSubjectPublicKeyInfo)]
    public async Task NewAccount_refuses_a_forged_algorithm_before_spending_the_nonce_and_registers_nothing(Refusal refusal)
    {
        CancellationToken cancellationToken = TestContext.Current.CancellationToken;
        using AcmeServerHarness harness = Harness();
        using AcmeTestClient client = new(harness);
        string nonce = await client.NewNonceAsync(cancellationToken);
        string before = await DatabaseState.OfAsync(harness, cancellationToken);

        AcmeResponse refused = await client.PostAsync(
            AcmeTestClient.NewAccountUrl,
            """{"termsOfServiceAgreed":true}""",
            cancellationToken,
            request =>
            {
                request.Nonce = nonce;
                Forge(request, refusal, client.Key);
            });

        Assert.Equal(HttpStatusCode.BadRequest, refused.StatusCode);
        Assert.Equal(ExpectedProblem(refusal), refused.Body);
        Assert.Equal(before, await DatabaseState.OfAsync(harness, cancellationToken));

        AcmeResponse retried = await client.PostAsync(
            AcmeTestClient.NewAccountUrl,
            """{"termsOfServiceAgreed":true}""",
            cancellationToken,
            request => request.Nonce = nonce);

        Assert.Equal(HttpStatusCode.Created, retried.StatusCode);
    }

    [Theory]
    [InlineData(Refusal.AlgorithmNone)]
    [InlineData(Refusal.HmacKeyedWithCanonicalJwk)]
    [InlineData(Refusal.HmacKeyedWithSubjectPublicKeyInfo)]
    [InlineData(Refusal.Es256KeyClaimingEs384)]
    [InlineData(Refusal.Es256KeyClaimingRs256)]
    [InlineData(Refusal.Rs256KeyClaimingEs256)]
    [InlineData(Refusal.JwkAndKid)]
    public async Task NewOrder_by_kid_refuses_a_forged_algorithm_or_key_binding_before_spending_the_nonce_and_leaves_no_trace(Refusal refusal)
    {
        CancellationToken cancellationToken = TestContext.Current.CancellationToken;
        using AcmeServerHarness harness = Harness();
        using AcmeTestClient client = new(harness, AcmeSigningKey.For(refusal is Refusal.Rs256KeyClaimingEs256 ? "RS256" : "ES256"));
        await client.RegisterAsync(cancellationToken);
        Assert.Equal(CanonicalJwkOf(client.Key), await StoredKeyAsync(harness, client.AccountId));
        harness.Clock.Advance(s_laterThanTheNextSignOfLife);
        string nonce = await client.NewNonceAsync(cancellationToken);
        string before = await DatabaseState.OfAsync(harness, cancellationToken);
        DateTime lastSeen = await LastSeenAsync(harness, client.AccountId);

        AcmeResponse refused = await client.PostAsync(
            AcmeTestClient.NewOrderUrl,
            OrderPayload,
            cancellationToken,
            request =>
            {
                request.Nonce = nonce;
                Forge(request, refusal, client.Key);
            });

        Assert.Equal(HttpStatusCode.BadRequest, refused.StatusCode);
        Assert.Equal(ExpectedProblem(refusal), refused.Body);
        Assert.Equal(before, await DatabaseState.OfAsync(harness, cancellationToken));
        Assert.Equal(lastSeen, await LastSeenAsync(harness, client.AccountId));

        AcmeResponse retried = await client.PostAsync(
            AcmeTestClient.NewOrderUrl,
            OrderPayload,
            cancellationToken,
            request => request.Nonce = nonce);

        Assert.Equal(HttpStatusCode.Created, retried.StatusCode);
    }

    [Theory]
    [InlineData(Refusal.AlgorithmNone)]
    [InlineData(Refusal.HmacKeyedWithCanonicalJwk)]
    [InlineData(Refusal.HmacKeyedWithSubjectPublicKeyInfo)]
    [InlineData(Refusal.JwkAndKid)]
    public async Task The_inner_JWS_of_a_key_rollover_refuses_a_forged_algorithm_or_key_binding_and_the_key_stays(Refusal refusal)
    {
        // The inner JWS is read only once the outer one has verified, and that spends the outer
        // nonce, as for any request the Account signed; what must not happen is the rollover.
        CancellationToken cancellationToken = TestContext.Current.CancellationToken;
        using AcmeServerHarness harness = Harness();
        using AcmeTestClient client = new(harness);
        using var newKey = AcmeSigningKey.Es256();
        await client.RegisterAsync(cancellationToken);
        string before = await DatabaseState.OfAsync(harness, cancellationToken);

        AcmeResponse refused = await client.RollKeyAsync(
            newKey,
            cancellationToken,
            configureInner: inner => Forge(inner, refusal, newKey, kid: client.AccountUrl));

        Assert.Equal(HttpStatusCode.BadRequest, refused.StatusCode);
        Assert.Equal(ExpectedProblem(refusal), refused.Body);
        Assert.Equal(before, await DatabaseState.OfAsync(harness, cancellationToken));
        Assert.Equal(CanonicalJwkOf(client.Key), await StoredKeyAsync(harness, client.AccountId));

        AcmeResponse retried = await client.RollKeyAsync(newKey, cancellationToken);

        Assert.Equal(HttpStatusCode.OK, retried.StatusCode);
    }

    [Theory]
    [InlineData(Resource.NewOrder)]
    [InlineData(Resource.AccountUpdate)]
    [InlineData(Resource.AccountDeactivation)]
    [InlineData(Resource.KeyChange)]
    [InlineData(Resource.RevokeCert)]
    public async Task A_request_signed_by_one_Accounts_key_under_another_Accounts_kid_is_refused_and_leaves_no_trace(Resource resource)
    {
        CancellationToken cancellationToken = TestContext.Current.CancellationToken;
        using AcmeServerHarness harness = Harness();
        using AcmeTestClient victim = new(harness);
        using AcmeTestClient attacker = new(harness);
        using var newKey = AcmeSigningKey.Es256();
        await victim.RegisterAsync(cancellationToken);
        await attacker.RegisterAsync(cancellationToken);
        using ECDsa certificateKey = CertificateSigningRequests.NewKey();
        X509Certificate2? certificate = resource is Resource.RevokeCert
            ? await IssuedToAsync(harness, victim, certificateKey)
            : null;
        harness.Clock.Advance(s_laterThanTheNextSignOfLife);

        // The attacker's own key, signing as the victim's Account.
        using AcmeTestClient forger = new(harness, AcmeSigningKey.Es256()) { AccountUrl = victim.AccountUrl };
        string nonce = await forger.NewNonceAsync(cancellationToken);
        string before = await DatabaseState.OfAsync(harness, cancellationToken);
        DateTime lastSeen = await LastSeenAsync(harness, victim.AccountId);
        Action<JwsRequestBuilder> forgedByAttacker = request =>
        {
            request.Nonce = nonce;
            request.SignWith = attacker.Key.Sign;
        };

        AcmeResponse refused = resource switch
        {
            Resource.NewOrder => await forger.PostAsync(AcmeTestClient.NewOrderUrl, OrderPayload, cancellationToken, forgedByAttacker),
            Resource.AccountUpdate => await forger.PostAsync(
                victim.AccountUrl!,
                """{"contact":["mailto:attacker@example.test"]}""",
                cancellationToken,
                forgedByAttacker),
            Resource.AccountDeactivation => await forger.PostAsync(
                victim.AccountUrl!,
                """{"status":"deactivated"}""",
                cancellationToken,
                forgedByAttacker),
            Resource.KeyChange => await victim.RollKeyAsync(newKey, cancellationToken, configureOuter: forgedByAttacker),
            _ => await forger.PostAsync(
                RevokeCertUrl,
                $$"""{"certificate":"{{Base64Url.EncodeToString(certificate!.RawData)}}","reason":1}""",
                cancellationToken,
                forgedByAttacker),
        };

        Assert.Equal(HttpStatusCode.BadRequest, refused.StatusCode);
        Assert.Equal(VerificationError, refused.Body);
        Assert.Equal(before, await DatabaseState.OfAsync(harness, cancellationToken));
        Assert.Equal(lastSeen, await LastSeenAsync(harness, victim.AccountId));
        Assert.Equal(CanonicalJwkOf(victim.Key), await StoredKeyAsync(harness, victim.AccountId));
        Assert.Empty(harness.CertificationAuthorityClient.Revocations);

        // The nonce is still good for the request the victim's own key signs.
        AcmeResponse retried = await victim.PostAsync(
            AcmeTestClient.NewOrderUrl,
            OrderPayload,
            cancellationToken,
            request => request.Nonce = nonce);

        Assert.Equal(HttpStatusCode.Created, retried.StatusCode);
    }

    /// <summary>A certificate the registered Account ordered and obtained, for revokeCert to aim at.</summary>
    private static async Task<X509Certificate2> IssuedToAsync(AcmeServerHarness harness, AcmeTestClient client, ECDsa key)
    {
        AcmeResponse order = await client.MakeReadyAsync(harness, TestContext.Current.CancellationToken, ("dns", "www.example.test"));
        AcmeResponse finalized = await client.FinalizeAsync(
            order,
            CertificateSigningRequests.WithoutSubject(key, "www.example.test"),
            TestContext.Current.CancellationToken);
        Assert.Equal(HttpStatusCode.OK, finalized.StatusCode);

        return Assert.Single(harness.CertificationAuthorityClient.Issued);
    }

    /// <summary>Turns an honest request into the refused one, signed so that only the refusal under test can stop it.</summary>
    private static void Forge(JwsRequestBuilder request, Refusal refusal, AcmeSigningKey key, string? kid = null)
    {
        switch (refusal)
        {
            case Refusal.AlgorithmNone:
                request.Algorithm = "none";
                request.SignWith = _ => [];
                break;
            case Refusal.HmacKeyedWithCanonicalJwk:
                request.Algorithm = "HS256";
                request.SignWith = input => HMACSHA256.HashData(Encoding.UTF8.GetBytes(CanonicalJwkOf(key)), input);
                break;
            case Refusal.HmacKeyedWithSubjectPublicKeyInfo:
                request.Algorithm = "HS256";
                request.SignWith = input => HMACSHA256.HashData(SubjectPublicKeyInfoOf(key), input);
                break;
            case Refusal.Es256KeyClaimingEs384:
                request.Algorithm = "ES384";
                break;
            case Refusal.Es256KeyClaimingRs256:
                request.Algorithm = "RS256";
                break;
            case Refusal.Rs256KeyClaimingEs256:
                request.Algorithm = "ES256";
                break;
            default:
                request.JwkJson = key.Jwk;
                request.Kid ??= kid;
                break;
        }
    }

    private static string ExpectedProblem(Refusal refusal) => refusal switch
    {
        Refusal.AlgorithmNone => Unsupported("none"),
        Refusal.HmacKeyedWithCanonicalJwk or Refusal.HmacKeyedWithSubjectPublicKeyInfo => Unsupported("HS256"),
        Refusal.Es256KeyClaimingEs384 => DoesNotFit("ES384", "ES256"),
        Refusal.Es256KeyClaimingRs256 => DoesNotFit("RS256", "ES256"),
        Refusal.Rs256KeyClaimingEs256 => DoesNotFit("ES256", "RS256"),
        _ => NotBoth,
    };

    private static string Unsupported(string algorithm) =>
        $$"""{"type":"urn:ietf:params:acme:error:badSignatureAlgorithm","detail":"JWS signature algorithm '{{algorithm}}' is not supported.","status":400,{{AllAlgorithms}}}""";

    private static string DoesNotFit(string claimed, string keyAlgorithm) =>
        $$"""{"type":"urn:ietf:params:acme:error:badSignatureAlgorithm","detail":"JWS signature algorithm '{{claimed}}' does not match the key; use '{{keyAlgorithm}}'.","status":400,{{AllAlgorithms}}}""";

    /// <summary>The RFC 7638 form: the required members in lexicographic order, which is what the ACME Server stores.</summary>
    private static string CanonicalJwkOf(AcmeSigningKey key)
    {
        JsonObject jwk = JsonNode.Parse(key.Jwk)!.AsObject();
        JsonObject canonical = [];

        foreach (KeyValuePair<string, JsonNode?> member in jwk.OrderBy(member => member.Key, StringComparer.Ordinal))
        {
            canonical[member.Key] = member.Value!.DeepClone();
        }

        return canonical.ToJsonString();
    }

    private static byte[] SubjectPublicKeyInfoOf(AcmeSigningKey key)
    {
        JsonObject jwk = JsonNode.Parse(key.Jwk)!.AsObject();
        using var ecdsa = ECDsa.Create(new ECParameters
        {
            Curve = ECCurve.NamedCurves.nistP256,
            Q = new ECPoint
            {
                X = Base64Url.DecodeFromChars(jwk["x"]!.GetValue<string>()),
                Y = Base64Url.DecodeFromChars(jwk["y"]!.GetValue<string>()),
            },
        });

        return ecdsa.ExportSubjectPublicKeyInfo();
    }

    private static async Task<DateTime> LastSeenAsync(AcmeServerHarness harness, string accountId)
    {
        await using AsyncServiceScope scope = harness.Services.CreateAsyncScope();

        return await scope.ServiceProvider.GetRequiredService<AcmeDbContext>().Accounts
            .Where(account => account.Id == accountId)
            .Select(account => account.LastSeenAtUtc)
            .SingleAsync(TestContext.Current.CancellationToken);
    }

    private static async Task<string> StoredKeyAsync(AcmeServerHarness harness, string accountId)
    {
        await using AsyncServiceScope scope = harness.Services.CreateAsyncScope();

        return await scope.ServiceProvider.GetRequiredService<AcmeDbContext>().Accounts
            .Where(account => account.Id == accountId)
            .Select(account => account.PublicKey)
            .SingleAsync(TestContext.Current.CancellationToken);
    }
}
