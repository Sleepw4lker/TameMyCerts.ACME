using System.Buffers.Text;
using System.Net;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using TameMyCerts.Acme.Domain.Auditing;
using TameMyCerts.Acme.Server.Tests.Harness;

namespace TameMyCerts.Acme.Server.Tests.Endpoints;

/// <summary>
/// Requests that would change another Account's resources rather than read them (RFC 8555 §7.1,
/// §7.3.6, §7.6): each is refused, the resource is left as it was, and its owner carries on as if
/// nothing had been sent. And an Authorization whose Validation failed proves nothing, so it is
/// never reused (RFC 8555 §7.1.6).
/// </summary>
public sealed class CrossAccountDestructiveRequestTests
{
    private const string AliceName = "alice.example.test";
    private const string BobName = "bob.example.test";
    private const string RevokeCertUrl = AcmeServerHarness.BaseUrl + "/acme/revoke-cert";

    private static AcmeServerHarness Harness() =>
        new AcmeServerHarness().WithCertificationAuthority(
            "CONTOSO-ISSUING-CA",
            new CertificateTemplateSpec("AcmeWebServer"));

    private static string RevocationPayload(X509Certificate2 certificate) =>
        $$"""{"certificate":"{{Base64Url.EncodeToString(certificate.RawData)}}"}""";

    [Fact]
    public async Task Another_Account_cannot_deactivate_an_Account_and_the_Account_stays_valid_and_places_Orders()
    {
        using AcmeServerHarness harness = Harness();
        using AcmeTestClient alice = new(harness);
        using AcmeTestClient bob = new(harness);
        await alice.RegisterAsync(TestContext.Current.CancellationToken);
        await bob.RegisterAsync(TestContext.Current.CancellationToken);

        AcmeResponse refused = await bob.PostAsync(alice.AccountUrl!, """{"status":"deactivated"}""", TestContext.Current.CancellationToken);
        AcmeResponse account = await alice.PostAsync(alice.AccountUrl!, "", TestContext.Current.CancellationToken);
        AcmeResponse order = await alice.NewOrderAsync(
            $$"""{"identifiers":[{"type":"dns","value":"{{AliceName}}"}]}""",
            TestContext.Current.CancellationToken);

        Assert.Equal(HttpStatusCode.Forbidden, refused.StatusCode);
        Assert.Equal(
            """{"type":"urn:ietf:params:acme:error:unauthorized","detail":"The Account in 'kid' is not the Account at this URL.","status":403}""",
            refused.Body);
        Assert.Empty(harness.AuditSink.Of(AuditEvents.AccountDeactivated));
        Assert.Equal(HttpStatusCode.OK, account.StatusCode);
        Assert.Contains("\"status\":\"valid\"", account.Body);
        Assert.Equal(HttpStatusCode.Created, order.StatusCode);
        Assert.StartsWith("""{"status":"pending",""", order.Body);
    }

    [Fact]
    public async Task Another_Account_s_POST_as_GET_to_a_Challenge_is_refused_and_its_owner_still_validates_it()
    {
        // The empty payload reads a Challenge, {} asks for it to be attempted (RFC 8555 §7.5.1);
        // OrderResourcesTests refuses the latter, this the former.
        using AcmeServerHarness harness = Harness();
        using AcmeTestClient alice = new(harness);
        using AcmeTestClient bob = new(harness);
        await alice.RegisterAsync(TestContext.Current.CancellationToken);
        await bob.RegisterAsync(TestContext.Current.CancellationToken);
        AcmeResponse order = await alice.NewOrderAsync(
            $$"""{"identifiers":[{"type":"dns","value":"{{AliceName}}"}]}""",
            TestContext.Current.CancellationToken);
        string authorizationUrl = RawJson.Strings(order.Body, "authorizations").Single();
        AcmeResponse authorization = await alice.PostAsync(authorizationUrl, "", TestContext.Current.CancellationToken);
        AcmeChallenge challenge = AcmeTestClient.ChallengeOf(authorization.Body, "http-01");

        AcmeResponse refused = await bob.PostAsync(challenge.Url, "", TestContext.Current.CancellationToken);
        await harness.RunBackgroundCycleAsync(TestContext.Current.CancellationToken);
        AcmeResponse untouched = await alice.PostAsync(challenge.Url, "", TestContext.Current.CancellationToken);
        bool attemptedBeforeTheOwnerAsked = harness.OutboundHttpProbe.Requests.Count > 0;
        alice.PublishHttpResponse(harness, AliceName, challenge);
        await alice.PostAsync(challenge.Url, "{}", TestContext.Current.CancellationToken);
        await harness.RunBackgroundCycleAsync(TestContext.Current.CancellationToken);
        AcmeResponse validated = await alice.PostAsync(challenge.Url, "", TestContext.Current.CancellationToken);

        Assert.Equal(HttpStatusCode.Forbidden, refused.StatusCode);
        Assert.Equal(
            """{"type":"urn:ietf:params:acme:error:unauthorized","detail":"This Challenge belongs to another Account.","status":403}""",
            refused.Body);
        Assert.Contains("\"status\":\"pending\"", untouched.Body);
        Assert.False(attemptedBeforeTheOwnerAsked);
        Assert.Contains("\"status\":\"valid\"", validated.Body);
    }

    [Fact]
    public async Task Another_Account_s_refused_finalize_leaves_the_Order_ready_and_its_owner_finalizes_it()
    {
        using AcmeServerHarness harness = Harness();
        using AcmeTestClient alice = new(harness);
        using AcmeTestClient bob = new(harness);
        await alice.RegisterAsync(TestContext.Current.CancellationToken);
        await bob.RegisterAsync(TestContext.Current.CancellationToken);
        AcmeResponse order = await alice.MakeReadyAsync(harness, TestContext.Current.CancellationToken, ("dns", AliceName));
        using ECDsa key = CertificateSigningRequests.NewKey();
        byte[] csr = CertificateSigningRequests.WithoutSubject(key, AliceName);

        AcmeResponse refused = await bob.FinalizeAsync(order, csr, TestContext.Current.CancellationToken);
        AcmeResponse afterwards = await alice.PostAsync(order.Location!, "", TestContext.Current.CancellationToken);
        int submittedBeforeTheOwnerFinalized = harness.CertificationAuthorityClient.Submissions.Count;
        AcmeResponse finalized = await alice.FinalizeAsync(order, csr, TestContext.Current.CancellationToken);

        Assert.Equal(HttpStatusCode.Forbidden, refused.StatusCode);
        Assert.Equal(
            """{"type":"urn:ietf:params:acme:error:unauthorized","detail":"This Order belongs to another Account.","status":403}""",
            refused.Body);
        Assert.StartsWith("""{"status":"ready",""", afterwards.Body);
        Assert.Equal(0, submittedBeforeTheOwnerFinalized);
        Assert.Equal(HttpStatusCode.OK, finalized.StatusCode);
        Assert.StartsWith("""{"status":"valid",""", finalized.Body);
        Assert.Single(harness.CertificationAuthorityClient.Submissions);
    }

    [Fact]
    public async Task The_key_of_one_issued_certificate_does_not_revoke_another_Account_s_certificate()
    {
        // Both certificates were issued here, so each has an Issuance Record; holding the key of
        // the one proves nothing about the other (RFC 8555 §7.6).
        using AcmeServerHarness harness = Harness();
        using AcmeTestClient alice = new(harness);
        using AcmeTestClient bob = new(harness);
        using ECDsa aliceKey = CertificateSigningRequests.NewKey();
        using ECDsa bobKey = CertificateSigningRequests.NewKey();
        X509Certificate2 aliceCertificate = await alice.ObtainCertificateAsync(harness, aliceKey, TestContext.Current.CancellationToken, AliceName);
        X509Certificate2 bobCertificate = await bob.ObtainCertificateAsync(harness, bobKey, TestContext.Current.CancellationToken, BobName);
        using AcmeTestClient holderOfAlicesKey = new(harness, AcmeSigningKey.FromEcdsa(aliceKey));

        AcmeResponse refused = await holderOfAlicesKey.PostAsync(RevokeCertUrl, RevocationPayload(bobCertificate), TestContext.Current.CancellationToken);
        int revokedBeforeTheOwners = harness.CertificationAuthorityClient.Revocations.Count;
        int auditedBeforeTheOwners =
            harness.AuditSink.Of(AuditEvents.CertificateRevoked).Count + harness.AuditSink.Of(AuditEvents.RevocationRefused).Count;
        AcmeResponse bobRevokes = await bob.PostAsync(RevokeCertUrl, RevocationPayload(bobCertificate), TestContext.Current.CancellationToken);
        AcmeResponse aliceKeyRevokes = await holderOfAlicesKey.PostAsync(RevokeCertUrl, RevocationPayload(aliceCertificate), TestContext.Current.CancellationToken);

        Assert.Equal(HttpStatusCode.Forbidden, refused.StatusCode);
        Assert.Equal(
            """{"type":"urn:ietf:params:acme:error:unauthorized","detail":"The key in 'jwk' is not the certificate's key. Sign the request with the certificate's own private key, or with the Account that ordered it by 'kid'.","status":403}""",
            refused.Body);
        Assert.Equal(0, revokedBeforeTheOwners);
        Assert.Equal(0, auditedBeforeTheOwners);

        // Neither certificate was marked revoked by the refusal: each is still revoked for the
        // first time by whoever may revoke it.
        Assert.Equal(HttpStatusCode.OK, bobRevokes.StatusCode);
        Assert.Equal(HttpStatusCode.OK, aliceKeyRevokes.StatusCode);
        Assert.Equal(
            [bobCertificate.SerialNumber, aliceCertificate.SerialNumber],
            harness.CertificationAuthorityClient.Revocations.Select(revocation => revocation.SerialNumber));
    }

    [Fact]
    public async Task An_Authorization_whose_Validation_failed_is_never_reused_and_a_new_Order_gets_a_pending_one()
    {
        // RFC 8555 §7.1.6: only a valid Authorization proves control. No retries, so the first
        // failed attempt fails the Authorization and its Order.
        using AcmeServerHarness harness = Harness().WithList("Acme:Validation:RetryDelays");
        using AcmeTestClient alice = new(harness);
        await alice.RegisterAsync(TestContext.Current.CancellationToken);
        AcmeChallenge failed = await alice.StartHttpChallengeAsync(AliceName, TestContext.Current.CancellationToken);
        await harness.RunBackgroundCycleAsync(TestContext.Current.CancellationToken);
        AcmeResponse failedAuthorization = await alice.PostAsync(failed.AuthorizationUrl!, "", TestContext.Current.CancellationToken);

        AcmeResponse order = await alice.NewOrderAsync(
            $$"""{"identifiers":[{"type":"dns","value":"{{AliceName}}"}]}""",
            TestContext.Current.CancellationToken);
        string authorizationUrl = RawJson.Strings(order.Body, "authorizations").Single();
        AcmeResponse authorization = await alice.PostAsync(authorizationUrl, "", TestContext.Current.CancellationToken);

        Assert.Contains("\"status\":\"invalid\",\"expires\"", failedAuthorization.Body);
        Assert.Equal(HttpStatusCode.Created, order.StatusCode);
        Assert.NotEqual(failed.OrderUrl, order.Location);
        Assert.StartsWith("""{"status":"pending",""", order.Body);
        Assert.NotEqual(failed.AuthorizationUrl, authorizationUrl);
        Assert.Contains("\"status\":\"pending\",\"expires\"", authorization.Body);
    }
}
