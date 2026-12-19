using System.Buffers.Text;
using System.Net;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using Microsoft.Extensions.DependencyInjection;
using TameMyCerts.Acme.Domain.Accounts;
using TameMyCerts.Acme.Domain.Auditing;
using TameMyCerts.Acme.Domain.Issuance;
using TameMyCerts.Acme.Domain.Tests.Accounts;
using TameMyCerts.Acme.Persistence;
using TameMyCerts.Acme.Server.Tests.Harness;

namespace TameMyCerts.Acme.Server.Tests.Endpoints;

/// <summary>
/// ML-DSA Account keys and request signatures (RFC 9964, ADR 0113) on every path a key signs:
/// newAccount, a request by <c>kid</c>, key rollover in both directions, and revocation with the
/// certificate's own key. The key binds the one algorithm its JWK states, and a host whose CNG
/// cannot verify ML-DSA neither advertises nor accepts it. Tests that sign with ML-DSA skip on a
/// host without post-quantum support; the CI runner is required to have it.
/// </summary>
public sealed class MlDsaAccountKeyTests
{
    private const string NoPostQuantum = "This host's CNG has no post-quantum support.";

    private const string RevokeCertUrl = AcmeServerHarness.BaseUrl + "/acme/revoke-cert";

    private const string DnsName = "www.example.test";

    private const string EveryAlgorithm = """["RS256","ES256","ES384","ES512","ML-DSA-44","ML-DSA-65","ML-DSA-87"]""";

    private const string ClassicalAlgorithms = """["RS256","ES256","ES384","ES512"]""";

    public static TheoryData<string> ParameterSets => ["ML-DSA-44", "ML-DSA-65", "ML-DSA-87"];

    private static AcmeServerHarness Harness() =>
        new AcmeServerHarness().WithCertificationAuthority(
            "CONTOSO-ISSUING-CA",
            new CertificateTemplateSpec("AcmeWebServer"),
            new CertificateTemplateSpec("AcmeWebServerPqc") { KeyAlgorithm = "ML-DSA:65", MinimumKeySize = 15616 });

    private static AcmeServerHarness HarnessWithoutPostQuantum()
    {
        AcmeServerHarness harness = Harness();
        harness.KeySupport.Unverifiable.UnionWith([KeyAlgorithm.MlDsa44, KeyAlgorithm.MlDsa65, KeyAlgorithm.MlDsa87]);

        return harness;
    }

    private static string BadSignatureAlgorithm(string detail, string algorithms) =>
        $$"""{"type":"urn:ietf:params:acme:error:badSignatureAlgorithm","detail":"{{detail}}","status":400,"algorithms":{{algorithms}}}""";

    private static string BadPublicKey(string detail) =>
        $$"""{"type":"urn:ietf:params:acme:error:badPublicKey","detail":"{{detail}}","status":400}""";

    [Theory]
    [MemberData(nameof(ParameterSets))]
    public async Task An_ML_DSA_key_registers_an_Account_and_signs_its_later_requests_by_kid(string algorithm)
    {
        Assert.SkipUnless(MLDsa.IsSupported, NoPostQuantum);
        using AcmeServerHarness harness = Harness();
        using AcmeTestClient client = new(harness, AcmeSigningKey.MlDsa(algorithm));

        AcmeResponse registered = await client.RegisterAsync(TestContext.Current.CancellationToken);
        AcmeResponse order = await client.NewOrderAsync(
            $$"""{"identifiers":[{"type":"dns","value":"{{DnsName}}"}]}""",
            TestContext.Current.CancellationToken);
        AcmeResponse account = await client.PostAsync(client.AccountUrl!, "", TestContext.Current.CancellationToken);

        Assert.Equal(HttpStatusCode.Created, registered.StatusCode);
        Assert.Equal(HttpStatusCode.Created, order.StatusCode);
        Assert.Equal(HttpStatusCode.OK, account.StatusCode);
    }

    [Fact]
    public async Task The_same_ML_DSA_key_finds_its_Account_again_by_its_thumbprint()
    {
        Assert.SkipUnless(MLDsa.IsSupported, NoPostQuantum);
        using AcmeServerHarness harness = Harness();
        using AcmeTestClient client = new(harness, AcmeSigningKey.MlDsa("ML-DSA-65"));
        AcmeResponse registered = await client.RegisterAsync(TestContext.Current.CancellationToken);

        client.AccountUrl = null;
        AcmeResponse again = await client.RegisterAsync(TestContext.Current.CancellationToken);

        Assert.Equal(HttpStatusCode.OK, again.StatusCode);
        Assert.Equal(registered.Location, again.Location);
    }

    [Fact]
    public async Task An_Account_rolls_over_from_RSA_to_ML_DSA_65_and_back_to_EC_and_only_the_current_key_is_honoured()
    {
        Assert.SkipUnless(MLDsa.IsSupported, NoPostQuantum);
        CancellationToken cancellationToken = TestContext.Current.CancellationToken;
        using AcmeServerHarness harness = Harness();
        using AcmeTestClient rsaClient = new(harness, AcmeSigningKey.Rs256());
        using var mlDsaKey = AcmeSigningKey.MlDsa("ML-DSA-65");
        using var ecKey = AcmeSigningKey.Es256();
        AcmeResponse registered = await rsaClient.RegisterAsync(cancellationToken);

        AcmeResponse toMlDsa = await rsaClient.RollKeyAsync(mlDsaKey, cancellationToken);
        using AcmeTestClient mlDsaClient = rsaClient.WithKey(harness, mlDsaKey);
        AcmeResponse orderAsMlDsa = await mlDsaClient.NewOrderAsync(
            $$"""{"identifiers":[{"type":"dns","value":"{{DnsName}}"}]}""",
            cancellationToken);
        AcmeResponse asRsaAfterwards = await rsaClient.PostAsync(rsaClient.AccountUrl!, "", cancellationToken);

        // No ratchet: an Account that moved to ML-DSA may move back to a classical key (ADR 0113).
        AcmeResponse toEc = await mlDsaClient.RollKeyAsync(ecKey, cancellationToken);
        using AcmeTestClient ecClient = mlDsaClient.WithKey(harness, ecKey);
        AcmeResponse asEc = await ecClient.PostAsync(ecClient.AccountUrl!, "", cancellationToken);
        AcmeResponse asMlDsaAfterwards = await mlDsaClient.PostAsync(mlDsaClient.AccountUrl!, "", cancellationToken);

        Assert.Equal(HttpStatusCode.OK, toMlDsa.StatusCode);
        Assert.Equal(HttpStatusCode.Created, orderAsMlDsa.StatusCode);
        Assert.Equal(HttpStatusCode.BadRequest, asRsaAfterwards.StatusCode);
        Assert.Equal(HttpStatusCode.OK, toEc.StatusCode);
        Assert.Equal(HttpStatusCode.OK, asEc.StatusCode);
        Assert.Equal(registered.Body, asEc.Body);
        Assert.Equal(HttpStatusCode.BadRequest, asMlDsaAfterwards.StatusCode);
        Assert.Equal(
            BadSignatureAlgorithm("JWS signature algorithm 'ML-DSA-65' does not match the key; use 'ES256'.", EveryAlgorithm),
            asMlDsaAfterwards.Body);
    }

    [Fact]
    public async Task A_certificate_for_an_ML_DSA_key_is_revoked_by_a_request_signed_with_that_key()
    {
        Assert.SkipUnless(MLDsa.IsSupported, NoPostQuantum);
        CancellationToken cancellationToken = TestContext.Current.CancellationToken;
        using AcmeServerHarness harness = Harness();
        using AcmeTestClient client = new(harness);
        using var certificateKey = MLDsa.GenerateKey(MLDsaAlgorithm.MLDsa65);
        await client.RegisterAsync(cancellationToken);
        AcmeResponse order = await client.MakeReadyAsync(harness, cancellationToken, ("dns", DnsName));
        AcmeResponse finalized = await client.FinalizeAsync(order, SigningRequest(certificateKey), cancellationToken);
        Assert.Equal(HttpStatusCode.OK, finalized.StatusCode);
        X509Certificate2 certificate = harness.CertificationAuthorityClient.Issued[^1];
        using AcmeTestClient holder = new(harness, AcmeSigningKey.FromMlDsa(certificateKey));

        AcmeResponse revoked = await holder.PostAsync(
            RevokeCertUrl,
            $$"""{"certificate":"{{Base64Url.EncodeToString(certificate.RawData)}}","reason":1}""",
            cancellationToken);

        Assert.Equal(HttpStatusCode.OK, revoked.StatusCode);
        Assert.Equal(certificate.SerialNumber, Assert.Single(harness.CertificationAuthorityClient.Revocations).SerialNumber);
    }

    [Theory]
    [InlineData("ML-DSA-44")]
    [InlineData("ML-DSA-87")]
    [InlineData("ES256")]
    public async Task A_header_alg_other_than_the_one_the_AKP_JWK_states_is_badSignatureAlgorithm_naming_the_key_s(string claimed)
    {
        Assert.SkipUnless(MLDsa.IsSupported, NoPostQuantum);
        using AcmeServerHarness harness = Harness();
        using AcmeTestClient client = new(harness, AcmeSigningKey.MlDsa("ML-DSA-65"));

        AcmeResponse response = await client.PostAsync(
            AcmeTestClient.NewAccountUrl,
            """{"termsOfServiceAgreed":true}""",
            TestContext.Current.CancellationToken,
            request => request.Algorithm = claimed);

        Assert.Equal(HttpStatusCode.BadRequest, response.StatusCode);
        Assert.Equal(
            BadSignatureAlgorithm($"JWS signature algorithm '{claimed}' does not match the key; use 'ML-DSA-65'.", EveryAlgorithm),
            response.Body);
    }

    [Theory]
    [InlineData("""{"kty":"AKP","pub":"AQAB"}""", "An AKP JWK needs an 'alg' member naming its algorithm (RFC 9964 §3).")]
    [InlineData("""{"kty":"AKP","alg":"ML-DSA-128","pub":"AQAB"}""", "Algorithm 'ML-DSA-128' is not supported for an AKP key; use ML-DSA-44, ML-DSA-65 or ML-DSA-87.")]
    [InlineData("""{"kty":"AKP","alg":"ML-DSA-65","pub":"AQAB"}""", "The 'pub' of an ML-DSA-65 key is 1952 octets, not 3.")]
    public async Task An_AKP_JWK_that_cannot_be_a_key_is_badPublicKey_naming_the_defect(string jwk, string detail)
    {
        // Read before the signature is checked, so no post-quantum support is needed to refuse it.
        using AcmeServerHarness harness = Harness();
        using AcmeTestClient client = new(harness, AcmeSigningKey.Es256());

        AcmeResponse response = await client.PostAsync(
            AcmeTestClient.NewAccountUrl,
            """{"termsOfServiceAgreed":true}""",
            TestContext.Current.CancellationToken,
            request =>
            {
                request.Algorithm = "ML-DSA-65";
                request.JwkJson = jwk;
            });

        Assert.Equal(HttpStatusCode.BadRequest, response.StatusCode);
        Assert.Equal(BadPublicKey(detail), response.Body);
    }

    [Fact]
    public async Task An_AKP_JWK_sent_as_an_Account_key_with_its_seed_is_badPublicKey()
    {
        using AcmeServerHarness harness = Harness();
        using AcmeTestClient client = new(harness, AcmeSigningKey.Es256());
        string jwk = Rfc9964Examples.Jwk("ML-DSA-44")[..^1] + ""","priv":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"}""";

        AcmeResponse response = await client.PostAsync(
            AcmeTestClient.NewAccountUrl,
            """{"termsOfServiceAgreed":true}""",
            TestContext.Current.CancellationToken,
            request =>
            {
                request.Algorithm = "ML-DSA-44";
                request.JwkJson = jwk;
            });

        Assert.Equal(HttpStatusCode.BadRequest, response.StatusCode);
        Assert.Equal(
            BadPublicKey("The JWK carries the private key member 'priv'; send the public key alone, and generate a new key, since this one has been disclosed."),
            response.Body);
    }

    [Fact]
    public async Task A_refusal_advertises_the_ML_DSA_algorithms_after_the_classical_ones_in_their_order()
    {
        using AcmeServerHarness harness = Harness();
        using AcmeTestClient client = new(harness);

        AcmeResponse response = await client.PostAsync(
            AcmeTestClient.NewAccountUrl,
            "{}",
            TestContext.Current.CancellationToken,
            request => request.Algorithm = "ML-DSA-128");

        Assert.Equal(
            BadSignatureAlgorithm("JWS signature algorithm 'ML-DSA-128' is not supported.", EveryAlgorithm),
            response.Body);
    }

    [Fact]
    public async Task On_a_host_without_post_quantum_CNG_ML_DSA_is_neither_advertised_nor_accepted()
    {
        // The request is refused on its header, before anything is verified, so this runs anywhere.
        using AcmeServerHarness harness = HarnessWithoutPostQuantum();
        using AcmeTestClient client = new(harness, AcmeSigningKey.Es256());

        AcmeResponse response = await client.PostAsync(
            AcmeTestClient.NewAccountUrl,
            """{"termsOfServiceAgreed":true}""",
            TestContext.Current.CancellationToken,
            request =>
            {
                request.Algorithm = "ML-DSA-65";
                request.JwkJson = Rfc9964Examples.Jwk("ML-DSA-65");
            });

        Assert.Equal(HttpStatusCode.BadRequest, response.StatusCode);
        Assert.Equal(
            BadSignatureAlgorithm("JWS signature algorithm 'ML-DSA-65' is not supported.", ClassicalAlgorithms),
            response.Body);
        Assert.Empty(harness.AuditSink.Of(AuditEvents.AccountCreated));
    }

    [Fact]
    public async Task On_a_host_without_post_quantum_CNG_an_ML_DSA_JWK_under_a_classical_alg_is_not_pointed_to_ML_DSA()
    {
        using AcmeServerHarness harness = HarnessWithoutPostQuantum();
        using AcmeTestClient client = new(harness, AcmeSigningKey.Es256());

        AcmeResponse response = await client.PostAsync(
            AcmeTestClient.NewAccountUrl,
            """{"termsOfServiceAgreed":true}""",
            TestContext.Current.CancellationToken,
            request => request.JwkJson = Rfc9964Examples.Jwk("ML-DSA-65"));

        Assert.Equal(HttpStatusCode.BadRequest, response.StatusCode);
        Assert.Equal(
            BadSignatureAlgorithm(
                "JWS signature algorithm 'ES256' does not match the key, which signs with 'ML-DSA-65', and this host cannot verify that; use a key of an algorithm listed.",
                ClassicalAlgorithms),
            response.Body);
    }

    [Fact]
    public async Task On_a_host_without_post_quantum_CNG_classical_keys_are_served_as_before()
    {
        using AcmeServerHarness harness = HarnessWithoutPostQuantum();
        using AcmeTestClient client = new(harness, AcmeSigningKey.Es384());

        AcmeResponse registered = await client.RegisterAsync(TestContext.Current.CancellationToken);

        Assert.Equal(HttpStatusCode.Created, registered.StatusCode);
    }

    [Theory]
    [InlineData(Tampered.Signature)]
    [InlineData(Tampered.Payload)]
    public async Task A_newAccount_whose_ML_DSA_signature_no_longer_verifies_is_malformed_and_registers_nothing(Tampered part)
    {
        Assert.SkipUnless(MLDsa.IsSupported, NoPostQuantum);
        using AcmeServerHarness harness = Harness();
        using AcmeTestClient client = new(harness, AcmeSigningKey.MlDsa("ML-DSA-65"));

        AcmeResponse response = await client.PostAsync(
            AcmeTestClient.NewAccountUrl,
            """{"termsOfServiceAgreed":true}""",
            TestContext.Current.CancellationToken,
            request => Tamper(request, part));

        Assert.Equal(HttpStatusCode.BadRequest, response.StatusCode);
        Assert.Equal(Malformed("JWS verification error"), response.Body);
        Assert.Empty(harness.AuditSink.Of(AuditEvents.AccountCreated));
    }

    [Theory]
    [InlineData(Tampered.Signature)]
    [InlineData(Tampered.Payload)]
    public async Task A_request_by_kid_whose_ML_DSA_signature_no_longer_verifies_is_malformed_and_the_Account_still_answers_its_key(Tampered part)
    {
        Assert.SkipUnless(MLDsa.IsSupported, NoPostQuantum);
        CancellationToken cancellationToken = TestContext.Current.CancellationToken;
        using AcmeServerHarness harness = Harness();
        using AcmeTestClient client = new(harness, AcmeSigningKey.MlDsa("ML-DSA-65"));
        AcmeResponse registered = await client.RegisterAsync(cancellationToken);

        AcmeResponse response = await client.PostAsync(client.AccountUrl!, "{}", cancellationToken, request => Tamper(request, part));
        AcmeResponse afterwards = await client.PostAsync(client.AccountUrl!, "", cancellationToken);

        Assert.Equal(HttpStatusCode.BadRequest, response.StatusCode);
        Assert.Equal(Malformed("JWS verification error"), response.Body);
        Assert.Equal(HttpStatusCode.OK, afterwards.StatusCode);
        Assert.Equal(registered.Body, afterwards.Body);
    }

    [Theory]
    [InlineData(InnerRefusal.AlgOfAnotherParameterSet)]
    [InlineData(InnerRefusal.SignatureTampered)]
    public async Task A_key_rollover_to_an_ML_DSA_key_whose_inner_JWS_names_another_parameter_set_or_does_not_verify_changes_nothing(InnerRefusal refusal)
    {
        Assert.SkipUnless(MLDsa.IsSupported, NoPostQuantum);
        CancellationToken cancellationToken = TestContext.Current.CancellationToken;
        using AcmeServerHarness harness = Harness();
        using AcmeTestClient client = new(harness, AcmeSigningKey.Es256());
        using var newKey = AcmeSigningKey.MlDsa("ML-DSA-65");
        await client.RegisterAsync(cancellationToken);

        AcmeResponse refused = await client.RollKeyAsync(
            newKey,
            cancellationToken,
            inner =>
            {
                if (refusal is InnerRefusal.AlgOfAnotherParameterSet)
                {
                    inner.Algorithm = "ML-DSA-44";
                }
                else
                {
                    Tamper(inner, Tampered.Signature);
                }
            });

        Assert.Equal(HttpStatusCode.BadRequest, refused.StatusCode);
        Assert.Equal(
            refusal is InnerRefusal.AlgOfAnotherParameterSet
                ? BadSignatureAlgorithm("JWS signature algorithm 'ML-DSA-44' does not match the key; use 'ML-DSA-65'.", EveryAlgorithm)
                : Malformed("Inner JWS verification error"),
            refused.Body);
        await AssertTheRolloverChangedNothingAsync(harness, client, newKey, cancellationToken);
    }

    [Fact]
    public async Task A_retired_ML_DSA_key_cannot_sign_a_key_rollover_for_the_Account_that_moved_to_another_ML_DSA_key()
    {
        // The retired key and the current one sign the same algorithm, so the refusal is the
        // signature's, not the algorithm's.
        Assert.SkipUnless(MLDsa.IsSupported, NoPostQuantum);
        CancellationToken cancellationToken = TestContext.Current.CancellationToken;
        using AcmeServerHarness harness = Harness();
        using AcmeTestClient retired = new(harness, AcmeSigningKey.MlDsa("ML-DSA-65"));
        using var currentKey = AcmeSigningKey.MlDsa("ML-DSA-65");
        using var wantedKey = AcmeSigningKey.Es256();
        await retired.RegisterAsync(cancellationToken);
        AcmeResponse rolled = await retired.RollKeyAsync(currentKey, cancellationToken);
        Assert.Equal(HttpStatusCode.OK, rolled.StatusCode);

        AcmeResponse refused = await retired.RollKeyAsync(wantedKey, cancellationToken);
        using AcmeTestClient current = retired.WithKey(harness, currentKey);
        AcmeResponse asCurrentKey = await current.PostAsync(current.AccountUrl!, "", cancellationToken);
        using AcmeTestClient asWantedKey = new(harness, wantedKey);
        AcmeResponse lookedUp = await asWantedKey.PostAsync(
            AcmeTestClient.NewAccountUrl,
            """{"onlyReturnExisting":true}""",
            cancellationToken);

        Assert.Equal(HttpStatusCode.BadRequest, refused.StatusCode);
        Assert.Equal(Malformed("JWS verification error"), refused.Body);
        Assert.Single(harness.AuditSink.Of(AuditEvents.AccountKeyRolledOver));
        Assert.Equal(HttpStatusCode.OK, asCurrentKey.StatusCode);
        Assert.Equal(HttpStatusCode.BadRequest, lookedUp.StatusCode);
    }

    [Fact]
    public async Task A_key_rollover_to_the_ML_DSA_key_the_Account_has_already_is_malformed()
    {
        Assert.SkipUnless(MLDsa.IsSupported, NoPostQuantum);
        CancellationToken cancellationToken = TestContext.Current.CancellationToken;
        using AcmeServerHarness harness = Harness();
        using AcmeTestClient client = new(harness, AcmeSigningKey.MlDsa("ML-DSA-65"));
        await client.RegisterAsync(cancellationToken);

        AcmeResponse refused = await client.RollKeyAsync(client.Key, cancellationToken);
        AcmeResponse afterwards = await client.PostAsync(client.AccountUrl!, "", cancellationToken);

        Assert.Equal(HttpStatusCode.BadRequest, refused.StatusCode);
        Assert.Equal(Malformed("The new key in the inner JWS is the key the Account has already."), refused.Body);
        Assert.Empty(harness.AuditSink.Of(AuditEvents.AccountKeyRolledOver));
        Assert.Equal(HttpStatusCode.OK, afterwards.StatusCode);
    }

    [Theory]
    [InlineData("ML-DSA-65", "JWS signature algorithm 'ML-DSA-65' is not supported.")]
    [InlineData("ES256", CannotVerifyMlDsa65)]
    public async Task On_a_host_without_post_quantum_CNG_an_ML_DSA_Account_is_refused_by_kid_and_not_pointed_to_ML_DSA(string claimed, string detail)
    {
        // An Account another node, one that verifies ML-DSA, registered or moved to an ML-DSA key.
        // Refused on its header, before anything is verified, so this runs anywhere.
        using AcmeServerHarness harness = HarnessWithoutPostQuantum();
        string accountUrl = await StoreMlDsa65AccountAsync(harness);
        using AcmeTestClient client = new(harness, AcmeSigningKey.Es256()) { AccountUrl = accountUrl };

        AcmeResponse response = await client.PostAsync(
            accountUrl,
            "",
            TestContext.Current.CancellationToken,
            request => request.Algorithm = claimed);

        Assert.Equal(HttpStatusCode.BadRequest, response.StatusCode);
        Assert.Equal(BadSignatureAlgorithm(detail, ClassicalAlgorithms), response.Body);
    }

    [Theory]
    [InlineData("ML-DSA-65", "JWS signature algorithm 'ML-DSA-65' is not supported.")]
    [InlineData("ES256", CannotVerifyMlDsa65)]
    public async Task On_a_host_without_post_quantum_CNG_a_key_rollover_to_an_ML_DSA_key_is_refused_and_changes_nothing(string claimed, string detail)
    {
        CancellationToken cancellationToken = TestContext.Current.CancellationToken;
        using AcmeServerHarness harness = HarnessWithoutPostQuantum();
        using AcmeTestClient client = new(harness, AcmeSigningKey.Es256());
        using var signer = AcmeSigningKey.Es256();
        await client.RegisterAsync(cancellationToken);

        AcmeResponse refused = await client.RollKeyAsync(
            signer,
            cancellationToken,
            inner =>
            {
                inner.Algorithm = claimed;
                inner.JwkJson = Rfc9964Examples.Jwk("ML-DSA-65");
            });
        AcmeResponse asOldKey = await client.PostAsync(client.AccountUrl!, "", cancellationToken);

        Assert.Equal(HttpStatusCode.BadRequest, refused.StatusCode);
        Assert.Equal(BadSignatureAlgorithm(detail, ClassicalAlgorithms), refused.Body);
        Assert.Empty(harness.AuditSink.Of(AuditEvents.AccountKeyRolledOver));
        Assert.Equal(HttpStatusCode.OK, asOldKey.StatusCode);
    }

    [Theory]
    [InlineData("ML-DSA-65", "JWS signature algorithm 'ML-DSA-65' is not supported.")]
    [InlineData("ES256", CannotVerifyMlDsa65)]
    public async Task On_a_host_without_post_quantum_CNG_a_revocation_signed_with_an_ML_DSA_certificate_key_is_refused(string claimed, string detail)
    {
        // Refused on the header, before the certificate in the payload is read.
        using AcmeServerHarness harness = HarnessWithoutPostQuantum();
        using AcmeTestClient holder = new(harness, AcmeSigningKey.Es256());

        AcmeResponse response = await holder.PostAsync(
            RevokeCertUrl,
            """{"certificate":"AQAB","reason":1}""",
            TestContext.Current.CancellationToken,
            request =>
            {
                request.Algorithm = claimed;
                request.JwkJson = Rfc9964Examples.Jwk("ML-DSA-65");
            });

        Assert.Equal(HttpStatusCode.BadRequest, response.StatusCode);
        Assert.Equal(BadSignatureAlgorithm(detail, ClassicalAlgorithms), response.Body);
        Assert.Empty(harness.CertificationAuthorityClient.Revocations);
    }

    public enum Tampered
    {
        /// <summary>One byte of the signature, after signing.</summary>
        Signature,

        /// <summary>One byte of the payload, after signing.</summary>
        Payload,
    }

    public enum InnerRefusal
    {
        /// <summary>The inner JWS of an ML-DSA-65 key claims ML-DSA-44.</summary>
        AlgOfAnotherParameterSet,

        /// <summary>One byte of the inner JWS's ML-DSA signature is flipped after signing.</summary>
        SignatureTampered,
    }

    private const string CannotVerifyMlDsa65 =
        "JWS signature algorithm 'ES256' does not match the key, which signs with 'ML-DSA-65', and this host cannot verify that; use a key of an algorithm listed.";

    private static string Malformed(string detail) =>
        $$"""{"type":"urn:ietf:params:acme:error:malformed","detail":"{{detail}}","status":400}""";

    /// <summary>Flips one bit in the middle of the signed part, leaving it well-formed base64url.</summary>
    private static void Tamper(JwsRequestBuilder request, Tampered part) =>
        request.EditEnvelope = envelope =>
        {
            string member = part is Tampered.Signature ? "signature" : "payload";
            byte[] octets = Base64Url.DecodeFromChars((string)envelope[member]!);
            octets[octets.Length / 2] ^= 0x01;
            envelope[member] = Base64Url.EncodeToString(octets);
        };

    /// <summary>The old key still signs for the Account, the new key is no Account's, and no rollover was audited.</summary>
    private static async Task AssertTheRolloverChangedNothingAsync(
        AcmeServerHarness harness,
        AcmeTestClient client,
        AcmeSigningKey newKey,
        CancellationToken cancellationToken)
    {
        AcmeResponse asOldKey = await client.PostAsync(client.AccountUrl!, "", cancellationToken);
        using AcmeTestClient asNewKey = new(harness, newKey);
        AcmeResponse lookedUp = await asNewKey.PostAsync(
            AcmeTestClient.NewAccountUrl,
            """{"onlyReturnExisting":true}""",
            cancellationToken);

        Assert.Empty(harness.AuditSink.Of(AuditEvents.AccountKeyRolledOver));
        Assert.Equal(HttpStatusCode.OK, asOldKey.StatusCode);
        Assert.Equal(HttpStatusCode.BadRequest, lookedUp.StatusCode);
        Assert.Equal(
            """{"type":"urn:ietf:params:acme:error:accountDoesNotExist","detail":"No Account is registered for this key. Register without onlyReturnExisting to create one.","status":400}""",
            lookedUp.Body);
    }

    /// <summary>Stores an Account whose key is RFC 9964's ML-DSA-65 example, as a node that verifies ML-DSA would have, and returns its URL.</summary>
    private static async Task<string> StoreMlDsa65AccountAsync(AcmeServerHarness harness)
    {
        const string accountId = "0123456789abcdef0123456789abcdef";
        DateTime now = harness.Clock.GetUtcNow().UtcDateTime;
        await using AsyncServiceScope scope = harness.Services.CreateAsyncScope();
        AcmeDbContext database = scope.ServiceProvider.GetRequiredService<AcmeDbContext>();
        database.Accounts.Add(new Account
        {
            Id = accountId,
            Thumbprint = Rfc9964Examples.ByAlgorithm["ML-DSA-65"].Thumbprint,
            PublicKey = Rfc9964Examples.CanonicalJwk("ML-DSA-65"),
            TermsOfServiceAgreed = true,
            CreatedAtUtc = now,
            LastSeenAtUtc = now,
        });
        await database.SaveChangesAsync(TestContext.Current.CancellationToken);

        return AcmeServerHarness.BaseUrl + "/acme/account/" + accountId;
    }

    /// <summary>A CSR for the ML-DSA key naming <see cref="DnsName"/>, with no subject, the way a client sends one.</summary>
    private static byte[] SigningRequest(MLDsa key)
    {
        // The platform marks writing a request with an ML-DSA key as for evaluation; the test only
        // needs a request the ACME Server reads, and the server reads it without that API.
#pragma warning disable SYSLIB5006
        CertificateRequest request = new(new X500DistinguishedName(string.Empty), key);
#pragma warning restore SYSLIB5006
        SubjectAlternativeNameBuilder alternativeNames = new();
        alternativeNames.AddDnsName(DnsName);
        request.CertificateExtensions.Add(alternativeNames.Build());

        return request.CreateSigningRequest();
    }
}
