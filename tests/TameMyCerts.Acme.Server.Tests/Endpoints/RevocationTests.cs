using System.Buffers.Text;
using System.Formats.Asn1;
using System.Net;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using TameMyCerts.Acme.Domain;
using TameMyCerts.Acme.Domain.Auditing;
using TameMyCerts.Acme.Domain.Issuance;
using TameMyCerts.Acme.Domain.Tests.Accounts;
using TameMyCerts.Acme.Persistence;
using TameMyCerts.Acme.Persistence.Stores;
using TameMyCerts.Acme.Server.Tests.Fakes;
using TameMyCerts.Acme.Server.Tests.Harness;
using TameMyCerts.Acme.Tests;

namespace TameMyCerts.Acme.Server.Tests.Endpoints;

/// <summary>
/// Revocation (RFC 8555 §7.6): a certificate this ACME Server issued is revoked at its
/// Certification Authority by the Account that ordered it or by whoever holds its private key,
/// and nothing else is revoked at all (ADR 0004). The Certification Authority is faked at the port.
/// </summary>
public sealed class RevocationTests
{
    private const string DnsName = "www.example.test";
    private const string ConfigurationString = "ca.example.test\\CONTOSO-ISSUING-CA";
    private const string RevokeCertUrl = AcmeServerHarness.BaseUrl + "/acme/revoke-cert";

    /// <summary>The list of accepted reasons that every refusal at the ACME layer ends with.</summary>
    private const string AcceptedReasons =
        "Use one of the RFC 5280 §5.3.1 codes 0 (unspecified), 1 (keyCompromise), 3 (affiliationChanged), " +
        "4 (superseded) or 5 (cessationOfOperation), or omit the reason.";

    private static AcmeServerHarness Harness() =>
        new AcmeServerHarness().WithCertificationAuthority(
            "CONTOSO-ISSUING-CA",
            new CertificateTemplateSpec("AcmeWebServer"),
            new CertificateTemplateSpec("AcmeWebServerRsa").ForRsa());

    private static string Payload(X509Certificate2 certificate, int? reason = null) =>
        reason is null
            ? $$"""{"certificate":"{{Base64Url.EncodeToString(certificate.RawData)}}"}"""
            : $$"""{"certificate":"{{Base64Url.EncodeToString(certificate.RawData)}}","reason":{{reason}}}""";

    /// <summary>Registers, orders and obtains one certificate, the key it was issued for staying with the caller.</summary>
    private static Task<X509Certificate2> ObtainAsync(
        AcmeServerHarness harness,
        AcmeTestClient client,
        AsymmetricAlgorithm key,
        CancellationToken cancellationToken) =>
        client.ObtainCertificateAsync(harness, key, cancellationToken, DnsName);

    [Fact]
    public async Task The_Account_that_ordered_a_certificate_revokes_it_and_a_second_attempt_is_alreadyRevoked()
    {
        using AcmeServerHarness harness = Harness();
        using AcmeTestClient client = new(harness);
        using ECDsa key = CertificateSigningRequests.NewKey();
        X509Certificate2 certificate = await ObtainAsync(harness, client, key, TestContext.Current.CancellationToken);

        AcmeResponse revoked = await client.PostAsync(RevokeCertUrl, Payload(certificate, reason: 1), TestContext.Current.CancellationToken);
        AcmeResponse again = await client.PostAsync(RevokeCertUrl, Payload(certificate, reason: 1), TestContext.Current.CancellationToken);

        Assert.Equal(HttpStatusCode.OK, revoked.StatusCode);
        Assert.Equal("", revoked.Body);
        Assert.NotNull(revoked.ReplayNonce);
        Assert.Equal(
            [(ConfigurationString, certificate.SerialNumber, RevocationReason.KeyCompromise)],
            harness.CertificationAuthorityClient.Revocations);

        Assert.Equal(HttpStatusCode.BadRequest, again.StatusCode);
        Assert.Equal("application/problem+json", again.ContentType);
        Assert.Equal(
            """{"type":"urn:ietf:params:acme:error:alreadyRevoked","detail":"This certificate has already been revoked.","status":400}""",
            again.Body);
    }

    [Theory]
    [InlineData("ES256")]
    [InlineData("RS256")]
    public async Task Whoever_holds_the_certificate_s_private_key_revokes_it_without_an_Account(string keyKind)
    {
        // RFC 8555 §7.6: an incident responder signs with the certificate's key in 'jwk' and
        // needs no Account at all — not even the one that ordered the certificate.
        using AcmeServerHarness harness = Harness().WithSetting("Logging:LogLevel:Default", "Information");
        using AcmeTestClient owner = new(harness);
        using AsymmetricAlgorithm key = keyKind is "RS256" ? CertificateSigningRequests.NewRsaKey() : CertificateSigningRequests.NewKey();
        X509Certificate2 certificate = await ObtainAsync(harness, owner, key, TestContext.Current.CancellationToken);
        using AcmeTestClient responder = new(harness, key is RSA rsa ? AcmeSigningKey.FromRsa(rsa) : AcmeSigningKey.FromEcdsa((ECDsa)key));

        AcmeResponse revoked = await responder.PostAsync(RevokeCertUrl, Payload(certificate), TestContext.Current.CancellationToken);

        Assert.Equal(HttpStatusCode.OK, revoked.StatusCode);
        Assert.Equal(
            [(ConfigurationString, certificate.SerialNumber, RevocationReason.Unspecified)],
            harness.CertificationAuthorityClient.Revocations);
        Assert.Single(harness.Log.Entries, entry => entry.Message.StartsWith(
            $"Revoked certificate {certificate.SerialNumber} at Certification Authority CONTOSO-ISSUING-CA with reason Unspecified for the holder of the certificate's key.",
            StringComparison.Ordinal));
    }

    [Theory]
    [InlineData("RSA", 1024)]
    [InlineData("RSA", 512)]
    [InlineData("ECDSA_P384", 384)]
    [InlineData("ECDSA_P521", 521)]
    public async Task Whoever_holds_the_key_of_a_certificate_from_any_Servable_Certificate_Template_revokes_it(
        string templateAlgorithm,
        int keySize)
    {
        // RFC 8555 §7.6: the floor for an Account key does not apply to this route, because the key
        // registers nothing and can only revoke. A template that allows a small RSA key, or another
        // curve, issues certificates this still revokes.
        using AcmeServerHarness harness = new AcmeServerHarness().WithCertificationAuthority(
            "CONTOSO-ISSUING-CA",
            new CertificateTemplateSpec("AcmeWeakKeys") { KeyAlgorithm = templateAlgorithm, MinimumKeySize = 512 });
        using AcmeTestClient owner = new(harness);
        using AsymmetricAlgorithm key = templateAlgorithm is "RSA"
            ? RSA.Create(keySize)
            : ECDsa.Create(ECCurve.CreateFromFriendlyName(templateAlgorithm is "ECDSA_P384" ? "nistP384" : "nistP521"));
        X509Certificate2 certificate = await ObtainAsync(harness, owner, key, TestContext.Current.CancellationToken);
        using AcmeTestClient responder = new(harness, key is RSA rsa ? AcmeSigningKey.FromRsa(rsa) : AcmeSigningKey.FromEcdsa((ECDsa)key));

        AcmeResponse revoked = await responder.PostAsync(RevokeCertUrl, Payload(certificate), TestContext.Current.CancellationToken);

        Assert.Equal(HttpStatusCode.OK, revoked.StatusCode);
        Assert.Equal(
            [(ConfigurationString, certificate.SerialNumber, RevocationReason.Unspecified)],
            harness.CertificationAuthorityClient.Revocations);
    }

    [Theory]
    [InlineData("Fermat", "Fermat's method")]
    [InlineData("ROCA", "ROCA")]
    public async Task Whoever_holds_a_Fermat_weak_certificate_key_still_revokes_with_it_though_it_cannot_register_an_Account(string vector, string weakness)
    {
        // A weak key is the case that most needs revoking, so the check that refuses it as an
        // Account key does not apply to the key a revocation is signed with. Finalize now refuses
        // such a key, so the certificate stands in the records as one issued before that check would.
        using AcmeServerHarness harness = Harness();
        using AcmeTestClient owner = new(harness);
        await owner.RegisterAsync(TestContext.Current.CancellationToken);
        RSAParameters parameters = vector is "Fermat" ? WeakRsaKeys.FermatWeak() : WeakRsaKeys.RocaWeak();
        using var key = RSA.Create(parameters);
        using X509Certificate2 certificate = harness.CertificationAuthorityClient.IssueBesideAcme(
            WeakRsaKeys.SigningRequest(parameters, DnsName));
        await RecordAsync(harness, owner.AccountId, certificate);
        using AcmeTestClient responder = new(harness, AcmeSigningKey.FromRsa(key));

        AcmeResponse revoked = await responder.PostAsync(RevokeCertUrl, Payload(certificate), TestContext.Current.CancellationToken);
        AcmeResponse registered = await responder.PostAsync(
            AcmeServerHarness.BaseUrl + "/acme/new-account",
            """{"termsOfServiceAgreed":true}""",
            TestContext.Current.CancellationToken);

        Assert.Equal(HttpStatusCode.OK, revoked.StatusCode);
        Assert.Equal(
            [(ConfigurationString, certificate.SerialNumber, RevocationReason.Unspecified)],
            harness.CertificationAuthorityClient.Revocations);
        Assert.Equal(HttpStatusCode.BadRequest, registered.StatusCode);
        Assert.Contains(weakness, registered.Body, StringComparison.Ordinal);
    }

    [Fact]
    public async Task A_small_RSA_key_still_cannot_register_an_Account()
    {
        using AcmeServerHarness harness = Harness();
        using var key = RSA.Create(1024);
        using AcmeTestClient client = new(harness, AcmeSigningKey.FromRsa(key));

        AcmeResponse refused = await client.PostAsync(
            AcmeServerHarness.BaseUrl + "/acme/new-account",
            """{"termsOfServiceAgreed":true}""",
            TestContext.Current.CancellationToken);

        Assert.Equal(HttpStatusCode.BadRequest, refused.StatusCode);
        Assert.Contains("RSA keys must be at least 2048 bits.", refused.Body, StringComparison.Ordinal);
    }

    [Fact]
    public async Task A_key_that_is_not_the_certificate_s_proves_nothing()
    {
        using AcmeServerHarness harness = Harness();
        using AcmeTestClient owner = new(harness);
        using ECDsa key = CertificateSigningRequests.NewKey();
        X509Certificate2 certificate = await ObtainAsync(harness, owner, key, TestContext.Current.CancellationToken);
        using AcmeTestClient stranger = new(harness);

        AcmeResponse refused = await stranger.PostAsync(RevokeCertUrl, Payload(certificate), TestContext.Current.CancellationToken);

        Assert.Equal(HttpStatusCode.Forbidden, refused.StatusCode);
        Assert.Equal(
            """{"type":"urn:ietf:params:acme:error:unauthorized","detail":"The key in 'jwk' is not the certificate's key. Sign the request with the certificate's own private key, or with the Account that ordered it by 'kid'.","status":403}""",
            refused.Body);
        Assert.Empty(harness.CertificationAuthorityClient.Revocations);
    }

    [Theory]
    [InlineData("ES256")]
    [InlineData("RS256")]
    public async Task The_certificate_s_key_in_jwk_proves_nothing_when_another_key_signed_the_request(string keyKind)
    {
        // Whoever holds only the certificate holds its public key, and can put it in 'jwk'. The
        // signature, made with a key of the same kind that is not the certificate's, must still be
        // verified against it, or anyone could revoke any certificate they have seen.
        using AcmeServerHarness harness = Harness();
        using AcmeTestClient owner = new(harness);
        using AsymmetricAlgorithm key = keyKind is "RS256" ? CertificateSigningRequests.NewRsaKey() : CertificateSigningRequests.NewKey();
        X509Certificate2 certificate = await ObtainAsync(harness, owner, key, TestContext.Current.CancellationToken);
        using AcmeTestClient forger = new(harness, key is RSA rsa ? AcmeSigningKey.FromRsa(rsa) : AcmeSigningKey.FromEcdsa((ECDsa)key));
        using var otherKey = AcmeSigningKey.For(keyKind);

        AcmeResponse refused = await forger.PostAsync(
            RevokeCertUrl,
            Payload(certificate, reason: 1),
            TestContext.Current.CancellationToken,
            request => request.SignWith = otherKey.Sign);

        Assert.Equal(HttpStatusCode.BadRequest, refused.StatusCode);
        Assert.Equal(
            """{"type":"urn:ietf:params:acme:error:malformed","detail":"JWS verification error","status":400}""",
            refused.Body);
        Assert.Empty(harness.CertificationAuthorityClient.Revocations);
        Assert.Null(await RevokedAtAsync(harness, certificate));
        Assert.Empty(harness.AuditSink.Of(AuditEvents.CertificateRevoked));
        Assert.Empty(harness.AuditSink.Of(AuditEvents.RevocationRefused));

        // The same request, signed with the certificate's own key, is what revokes it.
        AcmeResponse revoked = await forger.PostAsync(RevokeCertUrl, Payload(certificate, reason: 1), TestContext.Current.CancellationToken);
        Assert.Equal(HttpStatusCode.OK, revoked.StatusCode);
    }

    /// <summary>When the Issuance Record of the certificate was marked revoked, or null while it is not.</summary>
    private static async Task<DateTime?> RevokedAtAsync(AcmeServerHarness harness, X509Certificate2 certificate)
    {
        await using AsyncServiceScope scope = harness.Services.CreateAsyncScope();

        return await scope.ServiceProvider.GetRequiredService<AcmeDbContext>().IssuanceRecords
            .Where(record => record.SerialNumber == certificate.SerialNumber)
            .Select(record => record.RevokedAtUtc)
            .SingleAsync(TestContext.Current.CancellationToken);
    }

    [Fact]
    public async Task An_Account_holding_valid_Authorizations_for_every_name_in_the_certificate_revokes_it_too()
    {
        // RFC 8555 §7.6's third path: whoever has proved control of every Identifier is entitled
        // to a certificate for them, and so to the removal of one.
        using AcmeServerHarness harness = Harness();
        using AcmeTestClient owner = new(harness);
        using ECDsa key = CertificateSigningRequests.NewKey();
        X509Certificate2 certificate = await ObtainAsync(harness, owner, key, TestContext.Current.CancellationToken);
        using AcmeTestClient controller = new(harness);
        await controller.RegisterAsync(TestContext.Current.CancellationToken);
        await controller.MakeReadyAsync(harness, TestContext.Current.CancellationToken, ("dns", DnsName));

        AcmeResponse revoked = await controller.PostAsync(RevokeCertUrl, Payload(certificate, reason: 5), TestContext.Current.CancellationToken);

        Assert.Equal(HttpStatusCode.OK, revoked.StatusCode);
        Assert.Equal(
            [(ConfigurationString, certificate.SerialNumber, RevocationReason.CessationOfOperation)],
            harness.CertificationAuthorityClient.Revocations);
    }

    private const string OrderPayload = """{"identifiers":[{"type":"dns","value":"www.example.test"}]}""";

    /// <summary>
    /// The owner orders and obtains a certificate for the given names, and the other Account proves
    /// control of the same names. Returns the certificate and the URLs of the owner's Authorizations.
    /// </summary>
    private static async Task<(X509Certificate2 Certificate, IReadOnlyList<string> OwnerAuthorizations)> OwnedAndControlledAsync(
        AcmeServerHarness harness,
        AcmeTestClient owner,
        AcmeTestClient controller,
        params string[] names)
    {
        using ECDsa key = CertificateSigningRequests.NewKey();
        await owner.RegisterAsync(TestContext.Current.CancellationToken);
        AcmeResponse order = await owner.MakeReadyAsync(harness, TestContext.Current.CancellationToken, [.. names.Select(name => ("dns", name))]);
        await owner.FinalizeAsync(order, CertificateSigningRequests.WithoutSubject(key, names), TestContext.Current.CancellationToken);
        await controller.RegisterAsync(TestContext.Current.CancellationToken);
        await controller.MakeReadyAsync(harness, TestContext.Current.CancellationToken, [.. names.Select(name => ("dns", name))]);

        return (harness.CertificationAuthorityClient.Issued.Single(), RawJson.Strings(order.Body, "authorizations"));
    }

    [Fact]
    public async Task An_Account_that_proved_control_revokes_the_Authorizations_of_the_Account_that_ordered_the_certificate()
    {
        using AcmeServerHarness harness = Harness();
        using AcmeTestClient owner = new(harness);
        using AcmeTestClient controller = new(harness);
        (X509Certificate2 certificate, IReadOnlyList<string> authorizations) = await OwnedAndControlledAsync(harness, owner, controller, DnsName);
        AcmeResponse reordered = await owner.NewOrderAsync(OrderPayload, TestContext.Current.CancellationToken);
        Assert.StartsWith("""{"status":"ready",""", reordered.Body);

        AcmeResponse revoked = await controller.PostAsync(RevokeCertUrl, Payload(certificate, reason: 5), TestContext.Current.CancellationToken);

        Assert.Equal(HttpStatusCode.OK, revoked.StatusCode);
        AcmeResponse shown = await owner.PostAsync(authorizations.Single(), "", TestContext.Current.CancellationToken);
        Assert.Contains("\"status\":\"revoked\",\"expires\"", shown.Body, StringComparison.Ordinal);
        AcmeResponse unfinished = await owner.PostAsync(reordered.Location!, "", TestContext.Current.CancellationToken);
        Assert.StartsWith("""{"status":"invalid",""", unfinished.Body);
        AcmeResponse next = await owner.NewOrderAsync(OrderPayload, TestContext.Current.CancellationToken);
        Assert.StartsWith("""{"status":"pending",""", next.Body);
        Assert.DoesNotContain(authorizations.Single(), next.Body, StringComparison.Ordinal);
        AcmeResponse controllerAuthorization = await controller.NewOrderAsync(OrderPayload, TestContext.Current.CancellationToken);
        Assert.StartsWith("""{"status":"ready",""", controllerAuthorization.Body);
    }

    [Fact]
    public async Task Every_name_of_the_certificate_loses_the_Authorization_of_the_Account_that_ordered_it()
    {
        using AcmeServerHarness harness = Harness().WithSetting("Logging:LogLevel:Default", "Information");
        using AcmeTestClient owner = new(harness);
        using AcmeTestClient controller = new(harness);
        (X509Certificate2 certificate, IReadOnlyList<string> authorizations) =
            await OwnedAndControlledAsync(harness, owner, controller, DnsName, "mail.example.test");

        AcmeResponse revoked = await controller.PostAsync(RevokeCertUrl, Payload(certificate), TestContext.Current.CancellationToken);

        Assert.Equal(HttpStatusCode.OK, revoked.StatusCode);
        Assert.Equal(2, authorizations.Count);

        foreach (string authorization in authorizations)
        {
            AcmeResponse shown = await owner.PostAsync(authorization, "", TestContext.Current.CancellationToken);
            Assert.Contains("\"status\":\"revoked\",\"expires\"", shown.Body, StringComparison.Ordinal);
        }

        // The administrator is told who revoked, and which Authorizations the Account lost, each one.
        Assert.Single(harness.Log.Entries, entry => entry.Message.StartsWith(
            $"Revoked certificate {certificate.SerialNumber} at Certification Authority CONTOSO-ISSUING-CA with reason Unspecified for Account {controller.AccountId}.",
            StringComparison.Ordinal));
        string[] ids = [.. authorizations.Select(authorization => authorization[(authorization.LastIndexOf('/') + 1)..])];
        LogCaptureEntry lost = Assert.Single(harness.Log.Entries, entry => entry.Message.Contains("Authorizations set to revoked", StringComparison.Ordinal));
        Assert.Contains(
            lost.Message,
            (string[])[
                $"Account {owner.AccountId}, which ordered the revoked certificate, lost its valid Authorizations for the names in it to a third party that proved control of them. Authorizations set to revoked: [{ids[0]}, {ids[1]}].",
                $"Account {owner.AccountId}, which ordered the revoked certificate, lost its valid Authorizations for the names in it to a third party that proved control of them. Authorizations set to revoked: [{ids[1]}, {ids[0]}]."]);
    }

    [Fact]
    public async Task A_pending_Authorization_of_the_Account_that_ordered_the_certificate_is_left_alone()
    {
        using AcmeServerHarness harness = Harness();
        using AcmeTestClient owner = new(harness);
        using AcmeTestClient controller = new(harness);
        using ECDsa key = CertificateSigningRequests.NewKey();
        await owner.RegisterAsync(TestContext.Current.CancellationToken);
        AcmeResponse first = await owner.MakeReadyAsync(harness, TestContext.Current.CancellationToken, ("dns", DnsName));
        await owner.FinalizeAsync(first, CertificateSigningRequests.WithoutSubject(key, DnsName), TestContext.Current.CancellationToken);
        X509Certificate2 certificate = harness.CertificationAuthorityClient.Issued.Single();

        // Too little of the week is left for the next Order to reuse the valid Authorization, so it
        // gets a pending one for the same name.
        harness.Clock.Advance(TameMyCerts.Acme.Domain.Orders.Authorization.ValidLifetime - TimeSpan.FromHours(12));
        AcmeResponse second = await owner.NewOrderAsync(OrderPayload, TestContext.Current.CancellationToken);
        string pending = RawJson.Strings(second.Body, "authorizations").Single();
        await controller.RegisterAsync(TestContext.Current.CancellationToken);
        await controller.MakeReadyAsync(harness, TestContext.Current.CancellationToken, ("dns", DnsName));

        AcmeResponse revoked = await controller.PostAsync(RevokeCertUrl, Payload(certificate, reason: 5), TestContext.Current.CancellationToken);

        Assert.Equal(HttpStatusCode.OK, revoked.StatusCode);
        Assert.NotEqual(RawJson.Strings(first.Body, "authorizations").Single(), pending);
        AcmeResponse shownPending = await owner.PostAsync(pending, "", TestContext.Current.CancellationToken);
        AcmeResponse shownValid = await owner.PostAsync(RawJson.Strings(first.Body, "authorizations").Single(), "", TestContext.Current.CancellationToken);
        Assert.Contains("\"status\":\"pending\",\"expires\"", shownPending.Body, StringComparison.Ordinal);
        Assert.Contains("\"status\":\"revoked\",\"expires\"", shownValid.Body, StringComparison.Ordinal);
    }

    [Theory]
    [InlineData(0, RevocationReason.Unspecified)]
    [InlineData(5, RevocationReason.CessationOfOperation)]
    public async Task An_Account_that_proved_control_may_give_unspecified_or_cessationOfOperation_and_it_is_recorded_as_sent(
        int code,
        RevocationReason reason)
    {
        using AcmeServerHarness harness = Harness();
        using AcmeTestClient owner = new(harness);
        using AcmeTestClient controller = new(harness);
        (X509Certificate2 certificate, _) = await OwnedAndControlledAsync(harness, owner, controller, DnsName);

        AcmeResponse revoked = await controller.PostAsync(RevokeCertUrl, Payload(certificate, code), TestContext.Current.CancellationToken);

        Assert.Equal(HttpStatusCode.OK, revoked.StatusCode);
        Assert.Equal(reason, Assert.Single(harness.CertificationAuthorityClient.Revocations).Reason);
    }

    [Fact]
    public async Task An_Account_that_proved_control_may_omit_the_reason()
    {
        using AcmeServerHarness harness = Harness();
        using AcmeTestClient owner = new(harness);
        using AcmeTestClient controller = new(harness);
        (X509Certificate2 certificate, _) = await OwnedAndControlledAsync(harness, owner, controller, DnsName);

        AcmeResponse revoked = await controller.PostAsync(RevokeCertUrl, Payload(certificate), TestContext.Current.CancellationToken);

        Assert.Equal(HttpStatusCode.OK, revoked.StatusCode);
        Assert.Equal(RevocationReason.Unspecified, Assert.Single(harness.CertificationAuthorityClient.Revocations).Reason);
    }

    [Theory]
    [InlineData(1)]
    [InlineData(3)]
    [InlineData(4)]
    public async Task An_Account_that_proved_control_may_not_give_another_reason_and_nothing_changes(int code)
    {
        using AcmeServerHarness harness = Harness();
        using AcmeTestClient owner = new(harness);
        using AcmeTestClient controller = new(harness);
        (X509Certificate2 certificate, IReadOnlyList<string> authorizations) = await OwnedAndControlledAsync(harness, owner, controller, DnsName);

        AcmeResponse refused = await controller.PostAsync(RevokeCertUrl, Payload(certificate, code), TestContext.Current.CancellationToken);

        Assert.Equal(HttpStatusCode.BadRequest, refused.StatusCode);
        Assert.Equal(
            $$"""{"type":"urn:ietf:params:acme:error:badRevocationReason","detail":"Revocation reason {{code}} is not one this Account may give. An Account that did not order the certificate may revoke it only for cessation of operation: use reason 5 (cessationOfOperation) or 0 (unspecified), or omit the reason.","status":400}""",
            refused.Body);
        Assert.Empty(harness.CertificationAuthorityClient.Revocations);
        AcmeResponse shown = await owner.PostAsync(authorizations.Single(), "", TestContext.Current.CancellationToken);
        Assert.Contains("\"status\":\"valid\",\"expires\"", shown.Body, StringComparison.Ordinal);
        AcmeResponse retried = await controller.PostAsync(RevokeCertUrl, Payload(certificate, reason: 5), TestContext.Current.CancellationToken);
        Assert.Equal(HttpStatusCode.OK, retried.StatusCode);
    }

    [Theory]
    [InlineData(1, RevocationReason.KeyCompromise)]
    [InlineData(4, RevocationReason.Superseded)]
    public async Task The_Account_that_ordered_the_certificate_keeps_its_Authorizations_and_its_reasons(int code, RevocationReason reason)
    {
        using AcmeServerHarness harness = Harness();
        using AcmeTestClient owner = new(harness);
        using AcmeTestClient controller = new(harness);
        (X509Certificate2 certificate, IReadOnlyList<string> authorizations) = await OwnedAndControlledAsync(harness, owner, controller, DnsName);

        AcmeResponse revoked = await owner.PostAsync(RevokeCertUrl, Payload(certificate, code), TestContext.Current.CancellationToken);

        Assert.Equal(HttpStatusCode.OK, revoked.StatusCode);
        Assert.Equal(reason, Assert.Single(harness.CertificationAuthorityClient.Revocations).Reason);
        AcmeResponse shown = await owner.PostAsync(authorizations.Single(), "", TestContext.Current.CancellationToken);
        Assert.Contains("\"status\":\"valid\",\"expires\"", shown.Body, StringComparison.Ordinal);
        AcmeResponse next = await owner.NewOrderAsync(OrderPayload, TestContext.Current.CancellationToken);
        Assert.StartsWith("""{"status":"ready",""", next.Body);
    }

    [Fact]
    public async Task A_valid_Authorization_about_to_expire_still_entitles_its_Account_to_revoke()
    {
        // A new Order does not reuse an Authorization within Authorization.MinimumRemainingForReuse of
        // its expiry, but one that is valid now is exactly what RFC 8555 §7.6 asks for.
        using AcmeServerHarness harness = Harness();
        using AcmeTestClient owner = new(harness);
        using ECDsa key = CertificateSigningRequests.NewKey();
        X509Certificate2 certificate = await ObtainAsync(harness, owner, key, TestContext.Current.CancellationToken);
        using AcmeTestClient controller = new(harness);
        await controller.RegisterAsync(TestContext.Current.CancellationToken);
        await controller.MakeReadyAsync(harness, TestContext.Current.CancellationToken, ("dns", DnsName));
        harness.Clock.Advance(TameMyCerts.Acme.Domain.Orders.Authorization.ValidLifetime - TimeSpan.FromMinutes(5));

        AcmeResponse revoked = await controller.PostAsync(RevokeCertUrl, Payload(certificate), TestContext.Current.CancellationToken);

        Assert.Equal(HttpStatusCode.OK, revoked.StatusCode);
    }

    [Fact]
    public async Task An_Account_holding_Authorizations_for_only_some_of_the_names_cannot_revoke_it()
    {
        using AcmeServerHarness harness = Harness();
        using AcmeTestClient owner = new(harness);
        using ECDsa key = CertificateSigningRequests.NewKey();
        await owner.RegisterAsync(TestContext.Current.CancellationToken);
        AcmeResponse order = await owner.MakeReadyAsync(harness, TestContext.Current.CancellationToken, ("dns", DnsName), ("dns", "mail.example.test"));
        await owner.FinalizeAsync(order, CertificateSigningRequests.WithoutSubject(key, DnsName, "mail.example.test"), TestContext.Current.CancellationToken);
        X509Certificate2 certificate = harness.CertificationAuthorityClient.Issued.Single();
        using AcmeTestClient controller = new(harness);
        await controller.RegisterAsync(TestContext.Current.CancellationToken);
        await controller.MakeReadyAsync(harness, TestContext.Current.CancellationToken, ("dns", DnsName));

        AcmeResponse refused = await controller.PostAsync(RevokeCertUrl, Payload(certificate), TestContext.Current.CancellationToken);

        Assert.Equal(HttpStatusCode.Forbidden, refused.StatusCode);
        Assert.Empty(harness.CertificationAuthorityClient.Revocations);
    }

    /// <summary>Obtains a certificate for <see cref="DnsName"/> with the owner, and registers the other Account, which has placed no Order yet.</summary>
    private static async Task<X509Certificate2> CertificateAndOtherAccountAsync(
        AcmeServerHarness harness,
        AcmeTestClient owner,
        AcmeTestClient controller)
    {
        using ECDsa key = CertificateSigningRequests.NewKey();
        X509Certificate2 certificate = await ObtainAsync(harness, owner, key, TestContext.Current.CancellationToken);
        await controller.RegisterAsync(TestContext.Current.CancellationToken);

        return certificate;
    }

    private static async Task AssertRevocationRefusedAsync(AcmeServerHarness harness, AcmeTestClient controller, X509Certificate2 certificate)
    {
        AcmeResponse refused = await controller.PostAsync(RevokeCertUrl, Payload(certificate), TestContext.Current.CancellationToken);

        Assert.Equal(HttpStatusCode.Forbidden, refused.StatusCode);
        Assert.Contains("urn:ietf:params:acme:error:unauthorized", refused.Body, StringComparison.Ordinal);
        Assert.Empty(harness.CertificationAuthorityClient.Revocations);
    }

    [Fact]
    public async Task An_Account_that_merely_placed_an_Order_for_the_name_holds_a_pending_Authorization_and_cannot_revoke_it()
    {
        // RFC 8555 §7.6 asks for proved control of every Identifier; an Order placed and not
        // validated proves nothing, so only a valid Authorization counts.
        using AcmeServerHarness harness = Harness();
        using AcmeTestClient owner = new(harness);
        using AcmeTestClient controller = new(harness);
        X509Certificate2 certificate = await CertificateAndOtherAccountAsync(harness, owner, controller);
        await controller.NewOrderAsync($$"""{"identifiers":[{"type":"dns","value":"{{DnsName}}"}]}""", TestContext.Current.CancellationToken);

        await AssertRevocationRefusedAsync(harness, controller, certificate);
    }

    [Fact]
    public async Task An_Account_whose_Authorization_for_the_name_has_expired_cannot_revoke_it()
    {
        using AcmeServerHarness harness = Harness();
        using AcmeTestClient owner = new(harness);
        using AcmeTestClient controller = new(harness);
        X509Certificate2 certificate = await CertificateAndOtherAccountAsync(harness, owner, controller);
        await controller.MakeReadyAsync(harness, TestContext.Current.CancellationToken, ("dns", DnsName));
        harness.Clock.Advance(TameMyCerts.Acme.Domain.Orders.Authorization.ValidLifetime + TimeSpan.FromMinutes(1));

        await AssertRevocationRefusedAsync(harness, controller, certificate);
    }

    [Fact]
    public async Task An_Account_whose_Authorization_for_the_name_was_deactivated_cannot_revoke_it()
    {
        using AcmeServerHarness harness = Harness();
        using AcmeTestClient owner = new(harness);
        using AcmeTestClient controller = new(harness);
        X509Certificate2 certificate = await CertificateAndOtherAccountAsync(harness, owner, controller);
        AcmeResponse order = await controller.MakeReadyAsync(harness, TestContext.Current.CancellationToken, ("dns", DnsName));
        AcmeResponse deactivated = await controller.PostAsync(
            RawJson.Strings(order.Body, "authorizations").Single(),
            """{"status":"deactivated"}""",
            TestContext.Current.CancellationToken);

        Assert.Equal(HttpStatusCode.OK, deactivated.StatusCode);
        await AssertRevocationRefusedAsync(harness, controller, certificate);
    }

    /// <summary>
    /// A certificate with the given names as it would stand in an Issuance Record of another Account,
    /// which only a regression in the check that precedes the record (ADR 0014) could produce.
    /// </summary>
    private static async Task<X509Certificate2> RecordedCertificateAsync(
        AcmeServerHarness harness,
        string accountId,
        Action<SubjectAlternativeNameBuilder>? names)
    {
        using ECDsa key = CertificateSigningRequests.NewKey();
        CertificateRequest request = new("CN=recorded", key, HashAlgorithmName.SHA256);

        if (names is not null)
        {
            SubjectAlternativeNameBuilder builder = new();
            names(builder);
            request.CertificateExtensions.Add(builder.Build());
        }

        X509Certificate2 certificate = request.CreateSelfSigned(
            harness.Clock.GetUtcNow().AddDays(-1),
            harness.Clock.GetUtcNow().AddDays(30));
        await RecordAsync(harness, accountId, certificate);

        return certificate;
    }

    /// <summary>
    /// Writes the Issuance Record of a certificate for the Account straight into the store, as it
    /// stands once the Order it came from has been swept away.
    /// </summary>
    private static async Task RecordAsync(AcmeServerHarness harness, string accountId, X509Certificate2 certificate)
    {
        var key = KeyShape.Of(certificate.PublicKey.ExportSubjectPublicKeyInfo());
        await using AsyncServiceScope scope = harness.Services.CreateAsyncScope();
        IssuanceRecordStore records = scope.ServiceProvider.GetRequiredService<IssuanceRecordStore>();
        records.Add(new IssuanceRecord
        {
            Id = OpaqueIdentifier.New(),
            OrderId = "order-gone",
            AccountId = accountId,
            CertificationAuthorityName = "CONTOSO-ISSUING-CA",
            Identifiers = "dns:" + DnsName,
            IdentifierSetHash = TestHashes.LowercaseHex("hash"),
            CertificateTemplateName = "AcmeWebServer",
            CertificateTemplateOid = "1.3.6.1.4.1.311.21.8.1000.1",
            TemplateRevision = 1,
            TemplateOverlapPeriod = TimeSpan.FromDays(42),
            RenewalWindowOpensAtUtc = certificate.NotAfter.ToUniversalTime().AddDays(-42),
            KeyAlgorithmOid = key.AlgorithmOid,
            RsaKeySize = key.RsaKeySize,
            RequestedExtendedKeyUsages = "",
            ProfileNamed = false,
            ConfigurationString = ConfigurationString,
            RequestId = 4711,
            SerialNumber = certificate.SerialNumber,
            CertificateThumbprint = IssuedCertificate.ThumbprintOf(certificate),
            CsrHash = TestHashes.LowercaseHex("csr"),
            IssuedAtUtc = harness.Clock.GetUtcNow().UtcDateTime,
            NotAfterUtc = certificate.NotAfter.ToUniversalTime(),
        });
        await records.SaveAsync(TestContext.Current.CancellationToken);
    }

    [Fact]
    public async Task A_certificate_with_no_readable_names_is_revocable_by_no_other_Account()
    {
        // "Every name in it" is vacuously true of no names. ADR 0014 keeps such a certificate from
        // being issued; this does not rely on that.
        using AcmeServerHarness harness = Harness();
        using AcmeTestClient owner = new(harness);
        await owner.RegisterAsync(TestContext.Current.CancellationToken);
        using AcmeTestClient other = new(harness);
        await other.RegisterAsync(TestContext.Current.CancellationToken);
        using X509Certificate2 certificate = await RecordedCertificateAsync(harness, owner.AccountId, names: null);

        await AssertRevocationRefusedAsync(harness, other, certificate);
    }

    [Fact]
    public async Task A_certificate_with_a_name_of_a_kind_that_is_not_an_Identifier_is_revocable_by_no_other_Account()
    {
        // TryRead returns early with the names it had read: here the DNS name the other Account
        // holds a valid Authorization for, ahead of the e-mail address it cannot hold one for.
        using AcmeServerHarness harness = Harness();
        using AcmeTestClient owner = new(harness);
        await owner.RegisterAsync(TestContext.Current.CancellationToken);
        using AcmeTestClient other = new(harness);
        await other.RegisterAsync(TestContext.Current.CancellationToken);
        await other.MakeReadyAsync(harness, TestContext.Current.CancellationToken, ("dns", DnsName));
        using X509Certificate2 certificate = await RecordedCertificateAsync(
            harness,
            owner.AccountId,
            names =>
            {
                names.AddDnsName(DnsName);
                names.AddEmailAddress("admin@example.test");
            });

        await AssertRevocationRefusedAsync(harness, other, certificate);
    }

    [Fact]
    public async Task A_valid_Authorization_for_the_base_name_does_not_entitle_its_Account_to_revoke_a_wildcard_certificate()
    {
        // *.example.test and example.test are two Identifiers (RFC 8555 §7.1.3, §8.4): a name
        // proved over HTTP says nothing about the wildcard.
        using AcmeServerHarness harness = Harness();
        using AcmeTestClient owner = new(harness);
        await owner.RegisterAsync(TestContext.Current.CancellationToken);
        using AcmeTestClient other = new(harness);
        await other.RegisterAsync(TestContext.Current.CancellationToken);
        await other.MakeReadyAsync(harness, TestContext.Current.CancellationToken, ("dns", "example.test"));
        using X509Certificate2 certificate = await RecordedCertificateAsync(harness, owner.AccountId, names => names.AddDnsName("*.example.test"));

        await AssertRevocationRefusedAsync(harness, other, certificate);
    }

    [Fact]
    public async Task Another_Account_cannot_revoke_it()
    {
        using AcmeServerHarness harness = Harness();
        using AcmeTestClient owner = new(harness);
        using ECDsa key = CertificateSigningRequests.NewKey();
        X509Certificate2 certificate = await ObtainAsync(harness, owner, key, TestContext.Current.CancellationToken);
        using AcmeTestClient other = new(harness);
        await other.RegisterAsync(TestContext.Current.CancellationToken);

        AcmeResponse refused = await other.PostAsync(RevokeCertUrl, Payload(certificate), TestContext.Current.CancellationToken);

        Assert.Equal(HttpStatusCode.Forbidden, refused.StatusCode);
        Assert.Equal(
            """{"type":"urn:ietf:params:acme:error:unauthorized","detail":"This certificate was ordered by another Account, and this Account holds no valid Authorization for every name in it. Revoke it with the Account that ordered it, prove control of every name first, or sign the request with the certificate's own private key in 'jwk'.","status":403}""",
            refused.Body);
        Assert.Empty(harness.CertificationAuthorityClient.Revocations);
    }

    [Fact]
    public async Task A_certificate_the_ACME_Server_did_not_issue_is_refused_even_to_the_holder_of_its_key()
    {
        // ADR 0004: the same CA issued it, to an administrator enrolling directly, and the caller
        // holds its key. Revoking it would make an HTTP endpoint with officer rights a revocation
        // oracle against the whole CA, so the Issuance Record is what decides, not the key.
        using AcmeServerHarness harness = Harness();
        using ECDsa key = CertificateSigningRequests.NewKey();
        X509Certificate2 certificate = harness.CertificationAuthorityClient.IssueBesideAcme(
            CertificateSigningRequests.WithoutSubject(key, "intranet.example.test"));
        using AcmeTestClient holder = new(harness, AcmeSigningKey.FromEcdsa(key));

        AcmeResponse refused = await holder.PostAsync(RevokeCertUrl, Payload(certificate, reason: 1), TestContext.Current.CancellationToken);

        Assert.Equal(HttpStatusCode.NotFound, refused.StatusCode);
        Assert.Equal(
            """{"type":"urn:ietf:params:acme:error:malformed","detail":"This ACME Server did not issue this certificate, so it will not revoke it. Only a certificate obtained through this ACME Server can be revoked here; anything else is for the Certification Authority's administrators.","status":404}""",
            refused.Body);
        Assert.Empty(harness.CertificationAuthorityClient.Revocations);
    }

    [Theory]
    [InlineData("040100")]
    [InlineData("3005800301")]
    public async Task A_certificate_whose_authority_key_identifier_is_not_valid_DER_is_refused_as_not_issued_here_rather_than_failing(string authorityKeyIdentifier)
    {
        // Anyone can make such a certificate and sign the request with its key; the refusal's Audit
        // Event names the issuer key identifier, which the extension does not carry readably.
        using AcmeServerHarness harness = Harness();
        using ECDsa key = CertificateSigningRequests.NewKey();
        CertificateRequest request = new(new X500DistinguishedName("CN=intranet.example.test"), key, HashAlgorithmName.SHA256);
        request.CertificateExtensions.Add(new X509Extension("2.5.29.35", Convert.FromHexString(authorityKeyIdentifier), false));
        using X509Certificate2 certificate = request.CreateSelfSigned(DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddDays(30));
        using AcmeTestClient holder = new(harness, AcmeSigningKey.FromEcdsa(key));

        AcmeResponse refused = await holder.PostAsync(RevokeCertUrl, Payload(certificate, reason: 1), TestContext.Current.CancellationToken);

        Assert.Equal(HttpStatusCode.NotFound, refused.StatusCode);
        Assert.Equal(
            """{"type":"urn:ietf:params:acme:error:malformed","detail":"This ACME Server did not issue this certificate, so it will not revoke it. Only a certificate obtained through this ACME Server can be revoked here; anything else is for the Certification Authority's administrators.","status":404}""",
            refused.Body);
        Assert.Empty(harness.CertificationAuthorityClient.Revocations);
        AuditEvent audited = harness.AuditSink.One(AuditEvents.RevocationRefused);
        Assert.Equal(string.Empty, audited.Field(AuditFieldNames.IssuerKeyIdentifier));
        Assert.Equal(IssuedCertificate.ThumbprintOf(certificate), audited.Field(AuditFieldNames.CertificateThumbprint));
    }

    [Fact]
    public async Task A_certificate_with_the_issued_one_s_serial_number_but_different_bytes_is_not_the_issued_one()
    {
        // The Issuance Record is matched on the certificate as issued, not on its serial number:
        // a caller who knows a serial number (they are public) cannot dress up a key of their own
        // as the certificate and revoke it by possession.
        using AcmeServerHarness harness = Harness();
        using AcmeTestClient owner = new(harness);
        using ECDsa key = CertificateSigningRequests.NewKey();
        X509Certificate2 issued = await ObtainAsync(harness, owner, key, TestContext.Current.CancellationToken);
        using ECDsa impostorKey = CertificateSigningRequests.NewKey();
        CertificateRequest impostor = new(issued.SubjectName, impostorKey, HashAlgorithmName.SHA256);
        impostor.CertificateExtensions.Add(X509AuthorityKeyIdentifierExtension.CreateFromCertificate(
            harness.CertificationAuthorityClient.IssuingCertificate, true, false));
        using X509Certificate2 lookalike = impostor.Create(
            harness.CertificationAuthorityClient.IssuingCertificate.SubjectName,
            X509SignatureGenerator.CreateForECDsa(impostorKey),
            issued.NotBefore,
            issued.NotAfter,
            issued.SerialNumberBytes.ToArray());
        using AcmeTestClient holder = new(harness, AcmeSigningKey.FromEcdsa(impostorKey));

        AcmeResponse refused = await holder.PostAsync(RevokeCertUrl, Payload(lookalike), TestContext.Current.CancellationToken);

        Assert.Equal(HttpStatusCode.NotFound, refused.StatusCode);
        Assert.Empty(harness.CertificationAuthorityClient.Revocations);
    }

    [Theory]
    [InlineData(0, RevocationReason.Unspecified)]
    [InlineData(1, RevocationReason.KeyCompromise)]
    [InlineData(3, RevocationReason.AffiliationChanged)]
    [InlineData(4, RevocationReason.Superseded)]
    [InlineData(5, RevocationReason.CessationOfOperation)]
    public async Task A_reason_this_server_accepts_is_passed_through_as_it_is(int code, RevocationReason reason)
    {
        using AcmeServerHarness harness = Harness();
        using AcmeTestClient client = new(harness);
        using ECDsa key = CertificateSigningRequests.NewKey();
        X509Certificate2 certificate = await ObtainAsync(harness, client, key, TestContext.Current.CancellationToken);

        AcmeResponse revoked = await client.PostAsync(RevokeCertUrl, Payload(certificate, code), TestContext.Current.CancellationToken);

        Assert.Equal(HttpStatusCode.OK, revoked.StatusCode);
        Assert.Equal(reason, Assert.Single(harness.CertificationAuthorityClient.Revocations).Reason);
    }

    [Theory]
    [InlineData(2, "2 (cACompromise)")]
    [InlineData(6, "6 (certificateHold)")]
    [InlineData(7, "7")]
    [InlineData(8, "8 (removeFromCRL)")]
    [InlineData(9, "9 (privilegeWithdrawn)")]
    [InlineData(10, "10 (aACompromise)")]
    [InlineData(11, "11")]
    [InlineData(-1, "-1")]
    public async Task A_reason_this_server_does_not_accept_is_refused_here_rather_than_substituted(int code, string named)
    {
        // ADR 0015: ADCS answers E_INVALIDARG to privilegeWithdrawn and aaCompromise, which RFC
        // 8555 allows; removeFromCRL lifts a hold rather than revoking; 7 is unused. ADR 0015:
        // certificateHold is a revocation ADCS can reverse, so it stays at the CA; cACompromise is
        // the issuing CA's to declare, not a subscriber's. The client is told the reason it sent by
        // name and which reasons work, and nothing reaches the CA.
        using AcmeServerHarness harness = Harness();
        using AcmeTestClient client = new(harness);
        using ECDsa key = CertificateSigningRequests.NewKey();
        X509Certificate2 certificate = await ObtainAsync(harness, client, key, TestContext.Current.CancellationToken);

        AcmeResponse refused = await client.PostAsync(RevokeCertUrl, Payload(certificate, code), TestContext.Current.CancellationToken);

        Assert.Equal(HttpStatusCode.BadRequest, refused.StatusCode);
        Assert.Equal(
            $$"""{"type":"urn:ietf:params:acme:error:badRevocationReason","detail":"Revocation reason {{named}} is not one this ACME Server accepts. {{AcceptedReasons}}","status":400}""",
            refused.Body);
        Assert.Empty(harness.CertificationAuthorityClient.Revocations);
    }

    [Theory]
    [InlineData("{}", "The revocation request must carry the certificate in its 'certificate' member.")]
    [InlineData("""{"certificate":""}""", "The revocation request must carry the certificate in its 'certificate' member.")]
    [InlineData("""{"certificate":"MIIB+not/base64url="}""", "The 'certificate' member is not base64url. RFC 8555 §7.6 asks for the DER encoding, base64url with no padding.")]
    [InlineData("""{"certificate":"AQI="}""", "The 'certificate' member is not base64url. RFC 8555 §7.6 asks for the DER encoding, base64url with no padding.")]
    [InlineData("""{"certificate":"AQ ID"}""", "The 'certificate' member is not base64url. RFC 8555 §7.6 asks for the DER encoding, base64url with no padding.")]
    [InlineData("""{"certificate":"AQID\r\n"}""", "The 'certificate' member is not base64url. RFC 8555 §7.6 asks for the DER encoding, base64url with no padding.")]
    [InlineData("""{"certificate":"AQID"}""", "The 'certificate' member is not a DER encoded X.509 certificate.")]
    [InlineData("[]", "The request payload is not the JSON object this resource takes.")]
    public async Task A_payload_without_a_readable_certificate_is_malformed(string payload, string detail)
    {
        using AcmeServerHarness harness = Harness();
        using AcmeTestClient client = new(harness);
        await client.RegisterAsync(TestContext.Current.CancellationToken);

        AcmeResponse refused = await client.PostAsync(RevokeCertUrl, payload, TestContext.Current.CancellationToken);

        Assert.Equal(HttpStatusCode.BadRequest, refused.StatusCode);
        Assert.Equal(
            $$"""{"type":"urn:ietf:params:acme:error:malformed","detail":"{{detail}}","status":400}""",
            refused.Body);
    }

    [Theory]
    [InlineData("a zero octet after it")]
    [InlineData("a second copy after it")]
    [InlineData("PEM instead of DER")]
    [InlineData("its outer length indefinite")]
    public async Task A_certificate_member_that_is_not_exactly_the_DER_of_one_certificate_is_malformed_and_nothing_is_revoked(string spelling)
    {
        // RFC 8555 §7.6 asks for the DER of the certificate. The platform's loader reads the first
        // certificate out of whatever it is handed — PEM, BER, or DER with bytes after it — so the
        // member has to be judged as a whole, as the CSR of a finalize request is.
        using AcmeServerHarness harness = Harness();
        using AcmeTestClient client = new(harness);
        using ECDsa key = CertificateSigningRequests.NewKey();
        X509Certificate2 certificate = await ObtainAsync(harness, client, key, TestContext.Current.CancellationToken);
        byte[] der = certificate.RawData;
        byte[] sent = spelling switch
        {
            "a zero octet after it" => [.. der, 0x00],
            "a second copy after it" => [.. der, .. der],
            "PEM instead of DER" => Encoding.ASCII.GetBytes(certificate.ExportCertificatePem()),
            _ => [0x30, 0x80, .. ContentsOf(der), 0x00, 0x00],
        };

        AcmeResponse refused = await client.PostAsync(
            RevokeCertUrl,
            $$"""{"certificate":"{{Base64Url.EncodeToString(sent)}}"}""",
            TestContext.Current.CancellationToken);

        Assert.Equal(HttpStatusCode.BadRequest, refused.StatusCode);
        Assert.Equal(
            """{"type":"urn:ietf:params:acme:error:malformed","detail":"The 'certificate' member is not a DER encoded X.509 certificate.","status":400}""",
            refused.Body);
        Assert.Empty(harness.CertificationAuthorityClient.Revocations);
    }

    /// <summary>The contents octets of a DER TLV: what follows its tag and length.</summary>
    private static byte[] ContentsOf(byte[] der)
    {
        AsnDecoder.ReadEncodedValue(der, AsnEncodingRules.DER, out int contentsOffset, out int contentsLength, out _);

        return der.AsSpan(contentsOffset, contentsLength).ToArray();
    }

    [Theory]
    [InlineData("1.2.840.113549.1.1.4")]
    [InlineData("1.2.3.4")]
    public async Task A_certificate_signed_with_an_algorithm_the_platform_does_not_know_is_answered_with_a_problem_not_a_server_error(string oid)
    {
        using AcmeServerHarness harness = Harness();
        using AcmeTestClient client = new(harness);
        await client.RegisterAsync(TestContext.Current.CancellationToken);
        using RSA key = CertificateSigningRequests.NewRsaKey();
        using X509Certificate2 certificate = CertificateSigningRequests.SelfSignedWithSignatureAlgorithm(key, oid, DnsName);

        AcmeResponse refused = await client.PostAsync(RevokeCertUrl, Payload(certificate), TestContext.Current.CancellationToken);

        Assert.Equal(HttpStatusCode.NotFound, refused.StatusCode);
        Assert.Empty(harness.CertificationAuthorityClient.Revocations);
    }

    [Fact]
    public async Task When_the_CA_refuses_or_cannot_be_reached_the_client_is_told_and_may_try_again()
    {
        // ADR 0004: an Enrollment Identity without officer rights is a proper problem document,
        // not an interop failure. The record is not marked, so the retry after the administrator
        // grants the right reaches the CA again rather than being told 'already revoked'.
        using AcmeServerHarness harness = Harness().WithSetting("Logging:LogLevel:Default", "Information");
        using AcmeTestClient client = new(harness);
        using ECDsa key = CertificateSigningRequests.NewKey();
        X509Certificate2 certificate = await ObtainAsync(harness, client, key, TestContext.Current.CancellationToken);
        harness.CertificationAuthorityClient.RevokeFailure = new InvalidOperationException(
            "Certification Authority 'ca.example.test\\CONTOSO-ISSUING-CA' refused the Enrollment Identity access: it does not hold the 'Issue and Manage Certificates' (Certificate Manager, officer) right there.");

        AcmeResponse failed = await client.PostAsync(RevokeCertUrl, Payload(certificate, reason: 1), TestContext.Current.CancellationToken);
        harness.CertificationAuthorityClient.RevokeFailure = null;
        AcmeResponse retried = await client.PostAsync(RevokeCertUrl, Payload(certificate, reason: 1), TestContext.Current.CancellationToken);

        Assert.Equal(HttpStatusCode.InternalServerError, failed.StatusCode);
        Assert.Equal(
            """{"type":"urn:ietf:params:acme:error:serverInternal","detail":"Certification Authority CONTOSO-ISSUING-CA could not be reached or refused the revocation. The certificate has not been revoked; try again later. An administrator of this ACME Server can see the cause in its Readiness Report and Diagnostic Log.","status":500}""",
            failed.Body);
        Assert.Equal(HttpStatusCode.OK, retried.StatusCode);
        Assert.Equal(
            [(ConfigurationString, certificate.SerialNumber, RevocationReason.KeyCompromise)],
            harness.CertificationAuthorityClient.Revocations);

        // One failure, one line: the Error with the CA's words, and none for the answer.
        LogCaptureEntry logged = Assert.Single(harness.Log.Entries, entry => entry.Message.StartsWith("Revoking certificate", StringComparison.Ordinal));
        Assert.Equal(LogLevel.Error, logged.Level);
        Assert.Equal($"Revoking certificate {certificate.SerialNumber} at Certification Authority CONTOSO-ISSUING-CA failed.", logged.Message);
        Assert.Contains("'Issue and Manage Certificates'", logged.Exception, StringComparison.Ordinal);
        Assert.DoesNotContain(harness.Log.Entries, entry => entry.Message.Contains("was answered 500", StringComparison.Ordinal));
    }

    [Fact]
    public async Task A_request_signed_by_neither_an_Account_nor_an_embedded_key_is_refused_before_anything_is_read()
    {
        // The resource takes either 'kid' or 'jwk'; a JWS with neither fails the way every other
        // resource fails it, and no certificate is looked at.
        using AcmeServerHarness harness = Harness();
        using AcmeTestClient client = new(harness);
        using ECDsa key = CertificateSigningRequests.NewKey();
        X509Certificate2 certificate = await ObtainAsync(harness, client, key, TestContext.Current.CancellationToken);

        AcmeResponse refused = await client.PostAsync(
            RevokeCertUrl,
            Payload(certificate),
            TestContext.Current.CancellationToken,
            builder => builder.Kid = null);

        Assert.Equal(HttpStatusCode.BadRequest, refused.StatusCode);
        Assert.Equal(
            """{"type":"urn:ietf:params:acme:error:malformed","detail":"The JWS protected header must carry either 'jwk' or 'kid'.","status":400}""",
            refused.Body);
        Assert.Empty(harness.CertificationAuthorityClient.Revocations);
    }

    [Fact]
    public async Task The_chain_of_a_revoked_certificate_is_still_served()
    {
        // A client that revoked and then re-reads its certificate resource, as some do while
        // renewing, must not be told the certificate never existed.
        using AcmeServerHarness harness = Harness();
        using AcmeTestClient client = new(harness);
        using ECDsa key = CertificateSigningRequests.NewKey();
        await client.RegisterAsync(TestContext.Current.CancellationToken);
        AcmeResponse order = await client.MakeReadyAsync(harness, TestContext.Current.CancellationToken, ("dns", DnsName));
        AcmeResponse finalized = await client.FinalizeAsync(order, CertificateSigningRequests.WithoutSubject(key, DnsName), TestContext.Current.CancellationToken);
        string certificateUrl = RawJson.Text(finalized.Body, "certificate");
        X509Certificate2 certificate = harness.CertificationAuthorityClient.Issued.Single();

        await client.PostAsync(RevokeCertUrl, Payload(certificate), TestContext.Current.CancellationToken);
        AcmeResponse chain = await client.PostAsync(certificateUrl, "", TestContext.Current.CancellationToken);

        Assert.Equal(HttpStatusCode.OK, chain.StatusCode);
        Assert.StartsWith(PemEncoding.WriteString("CERTIFICATE", certificate.RawData), chain.Body);
    }

    [Theory]
    [InlineData(0, RevocationReason.Unspecified)]
    [InlineData(1, RevocationReason.KeyCompromise)]
    [InlineData(3, RevocationReason.AffiliationChanged)]
    [InlineData(4, RevocationReason.Superseded)]
    [InlineData(5, RevocationReason.CessationOfOperation)]
    public async Task Whoever_holds_the_certificate_s_private_key_may_give_any_reason_this_server_accepts(int code, RevocationReason reason)
    {
        // standards-conformance.md: the ordering Account and the holder of the certificate's key
        // may give any of 0, 1, 3, 4 and 5.
        using AcmeServerHarness harness = Harness();
        using AcmeTestClient owner = new(harness);
        using ECDsa key = CertificateSigningRequests.NewKey();
        X509Certificate2 certificate = await ObtainAsync(harness, owner, key, TestContext.Current.CancellationToken);
        using AcmeTestClient holder = new(harness, AcmeSigningKey.FromEcdsa(key));

        AcmeResponse revoked = await holder.PostAsync(RevokeCertUrl, Payload(certificate, code), TestContext.Current.CancellationToken);

        Assert.Equal(HttpStatusCode.OK, revoked.StatusCode);
        Assert.Equal(reason, Assert.Single(harness.CertificationAuthorityClient.Revocations).Reason);
    }

    [Theory]
    [InlineData("the certificate's key")]
    [InlineData("an Account that proved control")]
    public async Task RemoveFromCRL_is_refused_whoever_sends_it(string sender)
    {
        // Reason 8 lifts a hold rather than revoking (ADR 0015), so no requester may give it; the
        // ordering Account is refused it by A_reason_this_server_does_not_accept_is_refused_here_rather_than_substituted.
        using AcmeServerHarness harness = Harness();
        using AcmeTestClient owner = new(harness);
        using AcmeTestClient controller = new(harness);
        using ECDsa key = CertificateSigningRequests.NewKey();
        X509Certificate2 certificate = await ObtainAsync(harness, owner, key, TestContext.Current.CancellationToken);
        await controller.RegisterAsync(TestContext.Current.CancellationToken);
        await controller.MakeReadyAsync(harness, TestContext.Current.CancellationToken, ("dns", DnsName));
        using AcmeTestClient holder = new(harness, AcmeSigningKey.FromEcdsa(key));
        AcmeTestClient requester = sender is "the certificate's key" ? holder : controller;

        AcmeResponse refused = await requester.PostAsync(RevokeCertUrl, Payload(certificate, 8), TestContext.Current.CancellationToken);

        Assert.Equal(HttpStatusCode.BadRequest, refused.StatusCode);
        Assert.Equal(
            $$"""{"type":"urn:ietf:params:acme:error:badRevocationReason","detail":"Revocation reason 8 (removeFromCRL) is not one this ACME Server accepts. {{AcceptedReasons}}","status":400}""",
            refused.Body);
        Assert.Empty(harness.CertificationAuthorityClient.Revocations);
    }

    [Theory]
    [InlineData("the ordering Account")]
    [InlineData("the certificate's key")]
    [InlineData("an Account that proved control")]
    public async Task CertificateHold_is_refused_whoever_sends_it_and_a_later_revocation_still_reaches_the_CA(string sender)
    {
        // ADR 0015: a hold is the one revocation ADCS can reverse, and the Issuance Record's mark
        // cannot follow it back, so it stays at the CA. Nothing is marked, so the key holder's
        // keyCompromise afterwards is not answered alreadyRevoked but reaches the CA.
        using AcmeServerHarness harness = Harness();
        using AcmeTestClient owner = new(harness);
        using AcmeTestClient controller = new(harness);
        using ECDsa key = CertificateSigningRequests.NewKey();
        X509Certificate2 certificate = await ObtainAsync(harness, owner, key, TestContext.Current.CancellationToken);
        await controller.RegisterAsync(TestContext.Current.CancellationToken);
        await controller.MakeReadyAsync(harness, TestContext.Current.CancellationToken, ("dns", DnsName));
        using AcmeTestClient holder = new(harness, AcmeSigningKey.FromEcdsa(key));
        AcmeTestClient requester = sender switch
        {
            "the ordering Account" => owner,
            "the certificate's key" => holder,
            _ => controller,
        };

        AcmeResponse refused = await requester.PostAsync(RevokeCertUrl, Payload(certificate, 6), TestContext.Current.CancellationToken);

        Assert.Equal(HttpStatusCode.BadRequest, refused.StatusCode);
        Assert.Equal(
            $$"""{"type":"urn:ietf:params:acme:error:badRevocationReason","detail":"Revocation reason 6 (certificateHold) is not one this ACME Server accepts. {{AcceptedReasons}}","status":400}""",
            refused.Body);
        Assert.Empty(harness.CertificationAuthorityClient.Revocations);
        AcmeResponse revoked = await holder.PostAsync(RevokeCertUrl, Payload(certificate, 1), TestContext.Current.CancellationToken);
        Assert.Equal(HttpStatusCode.OK, revoked.StatusCode);
        Assert.Equal(RevocationReason.KeyCompromise, Assert.Single(harness.CertificationAuthorityClient.Revocations).Reason);
    }

    [Theory]
    [InlineData("the ordering Account")]
    [InlineData("the certificate's key")]
    [InlineData("an Account that proved control")]
    public async Task CACompromise_is_refused_whoever_sends_it_and_a_later_revocation_still_reaches_the_CA(string sender)
    {
        // A subscriber cannot credibly claim that the issuing CA's key is compromised, and the
        // reason would stand in the CRL for every relying party to read. The CA/Browser Forum,
        // Mozilla and Boulder refuse it for end-entity certificates; AD CS offers it in its
        // console, to an administrator. Nothing is marked, so a later keyCompromise reaches the CA.
        using AcmeServerHarness harness = Harness();
        using AcmeTestClient owner = new(harness);
        using AcmeTestClient controller = new(harness);
        using ECDsa key = CertificateSigningRequests.NewKey();
        X509Certificate2 certificate = await ObtainAsync(harness, owner, key, TestContext.Current.CancellationToken);
        await controller.RegisterAsync(TestContext.Current.CancellationToken);
        await controller.MakeReadyAsync(harness, TestContext.Current.CancellationToken, ("dns", DnsName));
        using AcmeTestClient holder = new(harness, AcmeSigningKey.FromEcdsa(key));
        AcmeTestClient requester = sender switch
        {
            "the ordering Account" => owner,
            "the certificate's key" => holder,
            _ => controller,
        };

        AcmeResponse refused = await requester.PostAsync(RevokeCertUrl, Payload(certificate, 2), TestContext.Current.CancellationToken);

        Assert.Equal(HttpStatusCode.BadRequest, refused.StatusCode);
        Assert.Equal(
            $$"""{"type":"urn:ietf:params:acme:error:badRevocationReason","detail":"Revocation reason 2 (cACompromise) is not one this ACME Server accepts. {{AcceptedReasons}}","status":400}""",
            refused.Body);
        Assert.Empty(harness.CertificationAuthorityClient.Revocations);
        AcmeResponse revoked = await holder.PostAsync(RevokeCertUrl, Payload(certificate, 1), TestContext.Current.CancellationToken);
        Assert.Equal(HttpStatusCode.OK, revoked.StatusCode);
        Assert.Equal(RevocationReason.KeyCompromise, Assert.Single(harness.CertificationAuthorityClient.Revocations).Reason);
    }

    [Fact]
    public async Task KeyCompromise_is_the_key_holder_s_to_give_and_not_that_of_an_Account_that_only_proved_control()
    {
        // security.md: the new owner of a name never asserts keyCompromise of a key it has not
        // seen. Whoever signs with the key has, by doing so, seen it.
        using AcmeServerHarness harness = Harness();
        using AcmeTestClient owner = new(harness);
        using AcmeTestClient controller = new(harness);
        using ECDsa key = CertificateSigningRequests.NewKey();
        X509Certificate2 certificate = await ObtainAsync(harness, owner, key, TestContext.Current.CancellationToken);
        await controller.RegisterAsync(TestContext.Current.CancellationToken);
        await controller.MakeReadyAsync(harness, TestContext.Current.CancellationToken, ("dns", DnsName));
        using AcmeTestClient holder = new(harness, AcmeSigningKey.FromEcdsa(key));

        AcmeResponse byController = await controller.PostAsync(RevokeCertUrl, Payload(certificate, 1), TestContext.Current.CancellationToken);
        AcmeResponse byHolder = await holder.PostAsync(RevokeCertUrl, Payload(certificate, 1), TestContext.Current.CancellationToken);

        Assert.Equal(HttpStatusCode.BadRequest, byController.StatusCode);
        Assert.Contains("\"type\":\"urn:ietf:params:acme:error:badRevocationReason\"", byController.Body, StringComparison.Ordinal);
        Assert.Equal(HttpStatusCode.OK, byHolder.StatusCode);
        Assert.Equal(
            [(ConfigurationString, certificate.SerialNumber, RevocationReason.KeyCompromise)],
            harness.CertificationAuthorityClient.Revocations);
    }

    [Theory]
    [InlineData("\"1\"")]
    [InlineData("1.5")]
    [InlineData("1e0")]
    [InlineData("true")]
    [InlineData("[1]")]
    [InlineData("2147483648")]
    [InlineData("-2147483649")]
    public async Task A_reason_that_is_not_a_JSON_integer_is_malformed_and_nothing_is_revoked(string reason)
    {
        // RFC 8555 §7.6: 'reason' is an int. One the ACME Server cannot read as one is neither
        // substituted with unspecified nor passed on.
        using AcmeServerHarness harness = Harness();
        using AcmeTestClient client = new(harness);
        using ECDsa key = CertificateSigningRequests.NewKey();
        X509Certificate2 certificate = await ObtainAsync(harness, client, key, TestContext.Current.CancellationToken);

        AcmeResponse refused = await client.PostAsync(
            RevokeCertUrl,
            $$"""{"certificate":"{{Base64Url.EncodeToString(certificate.RawData)}}","reason":{{reason}}}""",
            TestContext.Current.CancellationToken);

        Assert.Equal(HttpStatusCode.BadRequest, refused.StatusCode);
        Assert.Equal(
            """{"type":"urn:ietf:params:acme:error:malformed","detail":"The request payload is not the JSON object this resource takes.","status":400}""",
            refused.Body);
        Assert.Empty(harness.CertificationAuthorityClient.Revocations);
    }
}
