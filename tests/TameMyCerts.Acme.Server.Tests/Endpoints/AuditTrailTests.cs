using System.Buffers.Text;
using System.Net;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using TameMyCerts.Acme.Domain.Auditing;
using TameMyCerts.Acme.Domain.Issuance;
using TameMyCerts.Acme.Persistence;
using TameMyCerts.Acme.Server.Tests.Harness;

namespace TameMyCerts.Acme.Server.Tests.Endpoints;

/// <summary>
/// What the audit trail records, feature by feature (ADR 0009): every state change affecting
/// certificate trust or Account identity, complete enough on its own, written before the response
/// it describes. Audit Events are external behaviour and are asserted; Diagnostic Log content is not.
/// </summary>
public sealed class AuditTrailTests
{
    private const string CertificationAuthority = "CONTOSO-ISSUING-CA";
    private const string CertificateTemplate = "AcmeWebServer";
    private const string DnsName = "www.example.test";
    private const string RevokeCertUrl = AcmeServerHarness.BaseUrl + "/acme/revoke-cert";

    private static AcmeServerHarness Harness() =>
        new AcmeServerHarness().WithCertificationAuthority(CertificationAuthority, new CertificateTemplateSpec(CertificateTemplate) { MajorRevision = 3 });

    private static string RevokePayload(X509Certificate2 certificate, int reason) =>
        $$"""{"certificate":"{{Base64Url.EncodeToString(certificate.RawData)}}","reason":{{reason}}}""";

    private static async Task<(AcmeResponse Order, byte[] Csr)> ReadyOrderAsync(
        AcmeServerHarness harness,
        AcmeTestClient client,
        CancellationToken cancellationToken)
    {
        await client.RegisterAsync(cancellationToken);
        AcmeResponse order = await client.MakeReadyAsync(harness, cancellationToken, ("dns", DnsName));
        using ECDsa key = CertificateSigningRequests.NewKey();

        return (order, CertificateSigningRequests.WithoutSubject(key, DnsName));
    }

    private static void AssertEnvelope(AuditEvent auditEvent, string certificationAuthority, string certificateTemplate, string accountThumbprint, string accountId, string outcome)
    {
        Assert.Equal(certificationAuthority, auditEvent.Field(AuditFieldNames.CertificationAuthority));
        Assert.Equal(certificateTemplate, auditEvent.Field(AuditFieldNames.CertificateTemplate));
        Assert.Equal(accountThumbprint, auditEvent.Field(AuditFieldNames.AccountThumbprint));
        Assert.Equal(accountId, auditEvent.Field(AuditFieldNames.AccountId));
        Assert.Equal(outcome, auditEvent.Field(AuditFieldNames.Outcome));
        Assert.NotEqual(CorrelationContext.None, auditEvent.Field(AuditFieldNames.CorrelationId));
    }

    [Fact]
    public async Task Account_creation_records_the_key_the_address_and_the_client_but_no_contact()
    {
        using AcmeServerHarness harness = Harness();
        using AcmeTestClient client = new(harness);
        client.Http.DefaultRequestHeaders.UserAgent.ParseAdd("certbot/2.9.0");

        AcmeResponse registered = await client.RegisterAsync(
            TestContext.Current.CancellationToken,
            """{"termsOfServiceAgreed":true,"contact":["mailto:admin@example.test","mailto:pki@example.test"]}""");
        client.AccountUrl = null;
        await client.RegisterAsync(TestContext.Current.CancellationToken);

        AuditEvent created = harness.AuditSink.One(AuditEvents.AccountCreated);
        AssertEnvelope(created, "", "", client.Key.Thumbprint, client.AccountId, "Created");
        Assert.Equal(registered.Location![(registered.Location!.LastIndexOf('/') + 1)..], created.Field(AuditFieldNames.AccountId));
        Assert.Equal("203.0.113.10", created.Field(AuditFieldNames.SourceAddress));
        Assert.Equal("certbot/2.9.0", created.Field(AuditFieldNames.UserAgent));
        Assert.DoesNotContain(created.Fields, field => field.Value.Contains("mailto:", StringComparison.Ordinal));
        Assert.DoesNotContain("Contacts", created.Fields.Select(field => field.Name));
    }

    [Fact]
    public async Task A_request_with_no_source_address_records_an_empty_one_rather_than_nothing()
    {
        using AcmeServerHarness harness = Harness();
        harness.RemoteIpAddress = null;
        using AcmeTestClient client = new(harness);

        await client.RegisterAsync(TestContext.Current.CancellationToken);

        Assert.Equal("", harness.AuditSink.One(AuditEvents.AccountCreated).Field(AuditFieldNames.SourceAddress));
        Assert.Equal("", harness.AuditSink.One(AuditEvents.AccountCreated).Field(AuditFieldNames.UserAgent));
    }

    [Theory]
    [InlineData("::ffff:192.0.2.10", "192.0.2.10")]
    [InlineData("2001:db8::10", "2001:db8::10")]
    public async Task The_source_address_is_an_IPv4_client_as_IPv4_and_an_IPv6_client_as_it_is(string remote, string recorded)
    {
        using AcmeServerHarness harness = Harness();
        harness.RemoteIpAddress = IPAddress.Parse(remote);
        using AcmeTestClient client = new(harness);

        await client.RegisterAsync(TestContext.Current.CancellationToken);

        Assert.Equal(recorded, harness.AuditSink.One(AuditEvents.AccountCreated).Field(AuditFieldNames.SourceAddress));
    }

    [Fact]
    public async Task A_key_rollover_records_both_keys()
    {
        using AcmeServerHarness harness = Harness();
        using AcmeTestClient client = new(harness);
        using var newKey = AcmeSigningKey.Es256();
        await client.RegisterAsync(TestContext.Current.CancellationToken);

        await client.RollKeyAsync(newKey, TestContext.Current.CancellationToken);

        AuditEvent rolled = harness.AuditSink.One(AuditEvents.AccountKeyRolledOver);
        AssertEnvelope(rolled, "", "", newKey.Thumbprint, client.AccountId, "RolledOver");
        Assert.Equal(client.AccountId, rolled.Field(AuditFieldNames.AccountId));
        Assert.Equal(client.Key.Thumbprint, rolled.Field(AuditFieldNames.PreviousAccountThumbprint));

        // The Account keeps its identifier across the rollover, so the event of its creation under
        // the old key and this one under the new key name the same Account.
        AuditEvent created = harness.AuditSink.One(AuditEvents.AccountCreated);
        Assert.Equal(client.Key.Thumbprint, created.Field(AuditFieldNames.AccountThumbprint));
        Assert.Equal(created.Field(AuditFieldNames.AccountId), rolled.Field(AuditFieldNames.AccountId));
    }

    [Fact]
    public async Task A_refused_rollover_records_nothing()
    {
        using AcmeServerHarness harness = Harness();
        using AcmeTestClient client = new(harness);
        await client.RegisterAsync(TestContext.Current.CancellationToken);

        await client.RollKeyAsync(client.Key, TestContext.Current.CancellationToken);

        Assert.Empty(harness.AuditSink.Of(AuditEvents.AccountKeyRolledOver));
    }

    [Fact]
    public async Task Deactivation_records_the_Account_and_how_many_pending_Authorizations_went_with_it()
    {
        using AcmeServerHarness harness = Harness();
        using AcmeTestClient client = new(harness);
        await client.RegisterAsync(TestContext.Current.CancellationToken);
        await client.NewOrderAsync("""{"identifiers":[{"type":"dns","value":"www.example.test"},{"type":"dns","value":"api.example.test"}]}""", TestContext.Current.CancellationToken);

        await client.PostAsync(client.AccountUrl!, """{"status":"deactivated"}""", TestContext.Current.CancellationToken);

        AuditEvent deactivated = harness.AuditSink.One(AuditEvents.AccountDeactivated);
        AssertEnvelope(deactivated, "", "", client.Key.Thumbprint, client.AccountId, "Deactivated");
        Assert.Equal(client.AccountId, deactivated.Field(AuditFieldNames.AccountId));
        Assert.Equal("2", deactivated.Field(AuditFieldNames.DeactivatedAuthorizations));
    }

    [Fact]
    public async Task Issuance_records_the_certificate_the_Order_the_Template_Revision_and_who_asked()
    {
        using AcmeServerHarness harness = Harness();
        using AcmeTestClient client = new(harness);
        client.Http.DefaultRequestHeaders.UserAgent.ParseAdd("lego-cli/4.16.1 xenolf-acme/4.16.1");
        (AcmeResponse order, byte[] csr) = await ReadyOrderAsync(harness, client, TestContext.Current.CancellationToken);

        await client.FinalizeAsync(order, csr, TestContext.Current.CancellationToken);

        X509Certificate2 issued = Assert.Single(harness.CertificationAuthorityClient.Issued);
        AuditEvent auditEvent = harness.AuditSink.One(AuditEvents.CertificateIssued);
        AssertEnvelope(auditEvent, CertificationAuthority, CertificateTemplate, client.Key.Thumbprint, client.AccountId, "Issued");
        Assert.Equal(order.Location![(order.Location!.LastIndexOf('/') + 1)..], auditEvent.Field(AuditFieldNames.OrderId));
        Assert.Equal("dns:www.example.test", auditEvent.Field(AuditFieldNames.Identifiers));
        Assert.Equal(issued.SerialNumber, auditEvent.Field(AuditFieldNames.CertificateSerialNumber));
        Assert.Equal(IssuedCertificate.IssuerKeyIdentifierOf(issued), auditEvent.Field(AuditFieldNames.IssuerKeyIdentifier));
        Assert.Equal(IssuedCertificate.ThumbprintOf(issued), auditEvent.Field(AuditFieldNames.CertificateThumbprint));
        Assert.Equal("4711", auditEvent.Field(AuditFieldNames.RequestId));
        Assert.Equal("3", auditEvent.Field(AuditFieldNames.TemplateRevision));
        Assert.Equal(Convert.ToHexStringLower(SHA256.HashData(csr)), auditEvent.Field(AuditFieldNames.CsrHash));
        Assert.Equal("2027-03-01T12:00:00Z", auditEvent.Field(AuditFieldNames.NotAfter));
        Assert.Equal("203.0.113.10", auditEvent.Field(AuditFieldNames.SourceAddress));
        Assert.Equal("lego-cli/4.16.1 xenolf-acme/4.16.1", auditEvent.Field(AuditFieldNames.UserAgent));
        Assert.Equal("http-01=1", auditEvent.Field(AuditFieldNames.Validation));
        Assert.Equal("1", auditEvent.Field(AuditFieldNames.IdentifierCount));

        // The set hash is the Issuance Record's own, which is what finds the record from an event
        // whose Identifiers field had to be cut.
        await using AsyncServiceScope scope = harness.Services.CreateAsyncScope();
        IssuanceRecord record = await scope.ServiceProvider.GetRequiredService<AcmeDbContext>().IssuanceRecords
            .SingleAsync(TestContext.Current.CancellationToken);
        Assert.Equal(record.IdentifierSetHash, auditEvent.Field(AuditFieldNames.IdentifierSetHash));
    }

    [Fact]
    public async Task A_denial_by_the_Certification_Authority_records_its_disposition_code_and_message()
    {
        using AcmeServerHarness harness = Harness();
        using AcmeTestClient client = new(harness);
        (AcmeResponse order, byte[] csr) = await ReadyOrderAsync(harness, client, TestContext.Current.CancellationToken);
        harness.CertificationAuthorityClient.NextResult = CertificateSubmissionResult.Denied(4712, "Denied by policy module. The request contains no certificate template information, 0x80094801", lastStatus: 0);

        await client.FinalizeAsync(order, csr, TestContext.Current.CancellationToken);

        AuditEvent denied = harness.AuditSink.One(AuditEvents.CertificationAuthorityDenied);
        AssertEnvelope(denied, CertificationAuthority, CertificateTemplate, client.Key.Thumbprint, client.AccountId, "Denied");
        Assert.Equal(AuditEventSeverity.Warning, denied.Severity);
        Assert.Equal("4712", denied.Field(AuditFieldNames.RequestId));
        Assert.Equal("2", denied.Field(AuditFieldNames.DispositionCode));
        Assert.Equal("Denied by policy module. The request contains no certificate template information, 0x80094801", denied.Field(AuditFieldNames.DispositionMessage));
        Assert.Equal(Convert.ToHexStringLower(SHA256.HashData(csr)), denied.Field(AuditFieldNames.CsrHash));
        Assert.Empty(harness.AuditSink.Of(AuditEvents.CertificateIssued));
    }

    [Theory]
    [InlineData(false, "Revoked")]
    [InlineData(true, "RevocationFailed")]
    public async Task A_certificate_that_failed_verification_is_an_Error_carrying_the_mismatch_and_whether_the_revocation_succeeded(bool revocationFails, string revocationOutcome)
    {
        using AcmeServerHarness harness = Harness();
        using AcmeTestClient client = new(harness);
        (AcmeResponse order, byte[] csr) = await ReadyOrderAsync(harness, client, TestContext.Current.CancellationToken);
        harness.CertificationAuthorityClient.AdditionalDnsName = "evil.example.test";
        harness.CertificationAuthorityClient.RevokeFailure = revocationFails ? new IOException("Access is denied.", unchecked((int)0x80070005)) : null;

        await client.FinalizeAsync(order, csr, TestContext.Current.CancellationToken);

        X509Certificate2 issued = Assert.Single(harness.CertificationAuthorityClient.Issued);
        AuditEvent rejected = harness.AuditSink.One(AuditEvents.IssuedCertificateVerificationFailed);
        AssertEnvelope(rejected, CertificationAuthority, CertificateTemplate, client.Key.Thumbprint, client.AccountId, "Rejected");
        Assert.Equal(AuditEventSeverity.Error, rejected.Severity);
        Assert.Equal(issued.SerialNumber, rejected.Field(AuditFieldNames.CertificateSerialNumber));
        Assert.Equal("its subject alternative names are evil.example.test, www.example.test but the Order is for www.example.test", rejected.Field(AuditFieldNames.Mismatch));
        Assert.Equal(revocationOutcome, rejected.Field(AuditFieldNames.RevocationOutcome));
        Assert.Equal(
            revocationFails ? "0x80070005: Access is denied." : string.Empty,
            rejected.Field(AuditFieldNames.RevocationFailureReason));
        Assert.Empty(harness.AuditSink.Of(AuditEvents.CertificateIssued));
        Assert.Empty(harness.AuditSink.Of(AuditEvents.CertificationAuthorityRevocationFailed));

        IReadOnlyList<AuditEvent> revocations = harness.AuditSink.Of(AuditEvents.CertificateRevoked);
        if (revocationFails)
        {
            Assert.Empty(revocations);
            return;
        }

        AuditEvent revoked = Assert.Single(revocations);
        AssertEnvelope(revoked, CertificationAuthority, CertificateTemplate, string.Empty, string.Empty, "Revoked");
        Assert.Equal(rejected.Field(AuditFieldNames.CorrelationId), revoked.Field(AuditFieldNames.CorrelationId));
        Assert.Equal(rejected.Field(AuditFieldNames.OrderId), revoked.Field(AuditFieldNames.OrderId));
        Assert.Equal(issued.SerialNumber, revoked.Field(AuditFieldNames.CertificateSerialNumber));
        Assert.Equal("Unspecified", revoked.Field(AuditFieldNames.Reason));
        Assert.Equal("AcmeServer", revoked.Field(AuditFieldNames.RevokedBy));
        Assert.Equal(client.AccountId, revoked.Field(AuditFieldNames.OrderingAccountId));
    }

    [Fact]
    public async Task A_submission_the_sweep_gave_up_on_is_an_orphan_and_the_late_certificate_a_revocation_by_the_ACME_Server()
    {
        // ADR 0061: the sweep records the orphan with the window and hash an operator needs; when
        // the certificate arrives after all, it is revoked and that is a revocation like any other.
        using AcmeServerHarness harness = Harness();
        using AcmeTestClient client = new(harness);
        (AcmeResponse order, byte[] csr) = await ReadyOrderAsync(harness, client, TestContext.Current.CancellationToken);
        harness.CertificationAuthorityClient.WhileSubmitting = async _ =>
        {
            harness.Clock.Advance(TimeSpan.FromMinutes(5));
            await harness.RunAllCyclesAsync(TestContext.Current.CancellationToken);
        };

        await client.FinalizeAsync(order, csr, TestContext.Current.CancellationToken);

        X509Certificate2 issued = Assert.Single(harness.CertificationAuthorityClient.Issued);
        AuditEvent orphaned = harness.AuditSink.One(AuditEvents.SubmissionOrphaned);
        AssertEnvelope(orphaned, CertificationAuthority, CertificateTemplate, client.Key.Thumbprint, client.AccountId, "Orphaned");
        Assert.Matches("^[0-9a-f]{16}$", orphaned.Field(AuditFieldNames.CorrelationId));
        Assert.Equal("dns:www.example.test", orphaned.Field(AuditFieldNames.Identifiers));
        Assert.Equal(Convert.ToHexStringLower(SHA256.HashData(csr)), orphaned.Field(AuditFieldNames.CsrHash));
        Assert.Equal("", orphaned.Field(AuditFieldNames.CertificateSerialNumber));
        Assert.Equal("2026-03-01T12:00:00Z", orphaned.Field(AuditFieldNames.SubmittedAt));
        Assert.Equal("2026-03-01T12:05:00Z", orphaned.Field(AuditFieldNames.DetectedAt));

        AuditEvent revoked = harness.AuditSink.One(AuditEvents.CertificateRevoked);
        AssertEnvelope(revoked, CertificationAuthority, CertificateTemplate, string.Empty, string.Empty, "Revoked");
        Assert.Equal(issued.SerialNumber, revoked.Field(AuditFieldNames.CertificateSerialNumber));
        Assert.Equal("Unspecified", revoked.Field(AuditFieldNames.Reason));
        Assert.Equal("AcmeServer", revoked.Field(AuditFieldNames.RevokedBy));
        Assert.Equal(client.AccountId, revoked.Field(AuditFieldNames.OrderingAccountId));
        Assert.Empty(harness.AuditSink.Of(AuditEvents.CertificateIssued));
    }

    [Fact]
    public async Task A_late_certificate_that_could_not_be_revoked_is_a_second_orphan_carrying_its_serial_number()
    {
        using AcmeServerHarness harness = Harness();
        using AcmeTestClient client = new(harness);
        (AcmeResponse order, byte[] csr) = await ReadyOrderAsync(harness, client, TestContext.Current.CancellationToken);
        harness.CertificationAuthorityClient.RevokeFailure = new InvalidOperationException("Access is denied.");
        harness.CertificationAuthorityClient.WhileSubmitting = async _ =>
        {
            harness.Clock.Advance(TimeSpan.FromMinutes(5));
            await harness.RunAllCyclesAsync(TestContext.Current.CancellationToken);
        };

        await client.FinalizeAsync(order, csr, TestContext.Current.CancellationToken);

        X509Certificate2 issued = Assert.Single(harness.CertificationAuthorityClient.Issued);
        IReadOnlyList<AuditEvent> orphans = harness.AuditSink.Of(AuditEvents.SubmissionOrphaned);
        Assert.Equal(2, orphans.Count);
        Assert.Equal("", orphans[0].Field(AuditFieldNames.CertificateSerialNumber));
        Assert.Equal(issued.SerialNumber, orphans[1].Field(AuditFieldNames.CertificateSerialNumber));
        Assert.Empty(harness.AuditSink.Of(AuditEvents.CertificationAuthorityRevocationFailed));
        Assert.Equal("2026-03-01T12:00:00Z", orphans[1].Field(AuditFieldNames.SubmittedAt));
        Assert.Empty(harness.AuditSink.Of(AuditEvents.CertificateRevoked));
    }

    [Fact]
    public async Task The_terminal_failure_of_an_Authorization_is_recorded_once_and_attempts_are_not()
    {
        using AcmeServerHarness harness = Harness().WithList("Acme:Validation:RetryDelays", "00:00:10");
        using AcmeTestClient client = new(harness);
        await client.RegisterAsync(TestContext.Current.CancellationToken);
        AcmeChallenge challenge = await client.StartHttpChallengeAsync(DnsName, TestContext.Current.CancellationToken);

        await harness.RunAllCyclesAsync(TestContext.Current.CancellationToken);
        Assert.Empty(harness.AuditSink.Of(AuditEvents.AuthorizationFailed));
        harness.Clock.Advance(TimeSpan.FromSeconds(10));
        await harness.RunAllCyclesAsync(TestContext.Current.CancellationToken);

        AuditEvent failed = harness.AuditSink.One(AuditEvents.AuthorizationFailed);
        AssertEnvelope(failed, "", "", client.Key.Thumbprint, client.AccountId, "Failed");
        Assert.Equal(AuditEventSeverity.Warning, failed.Severity);
        Assert.Equal(challenge.AuthorizationUrl![(challenge.AuthorizationUrl!.LastIndexOf('/') + 1)..], failed.Field(AuditFieldNames.AuthorizationId));
        Assert.Equal("dns:www.example.test", failed.Field(AuditFieldNames.Identifier));
        Assert.Equal("http-01", failed.Field(AuditFieldNames.ChallengeType));
        Assert.StartsWith("urn:ietf:params:acme:error:", failed.Field(AuditFieldNames.ErrorType));
        Assert.NotEmpty(failed.Field(AuditFieldNames.ErrorDetail)!);
    }

    [Fact]
    public async Task Revocation_by_the_ordering_Account_records_the_certificate_the_reason_and_who_asked()
    {
        using AcmeServerHarness harness = Harness();
        using AcmeTestClient client = new(harness);
        using ECDsa key = CertificateSigningRequests.NewKey();
        X509Certificate2 certificate = await client.ObtainCertificateAsync(harness, key, TestContext.Current.CancellationToken, DnsName);

        await client.PostAsync(RevokeCertUrl, RevokePayload(certificate, reason: 1), TestContext.Current.CancellationToken);
        await client.PostAsync(RevokeCertUrl, RevokePayload(certificate, reason: 1), TestContext.Current.CancellationToken);

        AuditEvent revoked = harness.AuditSink.One(AuditEvents.CertificateRevoked);
        AssertEnvelope(revoked, CertificationAuthority, CertificateTemplate, client.Key.Thumbprint, client.AccountId, "Revoked");
        Assert.Equal(certificate.SerialNumber, revoked.Field(AuditFieldNames.CertificateSerialNumber));
        Assert.Equal(IssuedCertificate.IssuerKeyIdentifierOf(certificate), revoked.Field(AuditFieldNames.IssuerKeyIdentifier));
        Assert.Equal(IssuedCertificate.ThumbprintOf(certificate), revoked.Field(AuditFieldNames.CertificateThumbprint));
        Assert.Equal(harness.AuditSink.One(AuditEvents.CertificateIssued).Field(AuditFieldNames.OrderId), revoked.Field(AuditFieldNames.OrderId));
        Assert.Equal("1", revoked.Field(AuditFieldNames.ReasonCode));
        Assert.Equal("KeyCompromise", revoked.Field(AuditFieldNames.Reason));
        Assert.Equal("OrderingAccount", revoked.Field(AuditFieldNames.RevokedBy));
        Assert.Equal(client.AccountId, revoked.Field(AuditFieldNames.OrderingAccountId));
    }

    [Fact]
    public async Task Revocation_by_the_holder_of_the_certificates_key_records_no_Account()
    {
        using AcmeServerHarness harness = Harness();
        using AcmeTestClient client = new(harness);
        using ECDsa key = CertificateSigningRequests.NewKey();
        X509Certificate2 certificate = await client.ObtainCertificateAsync(harness, key, TestContext.Current.CancellationToken, DnsName);
        using AcmeTestClient holder = new(harness, AcmeSigningKey.FromEcdsa(key));

        AcmeResponse response = await holder.PostAsync(RevokeCertUrl, RevokePayload(certificate, reason: 0), TestContext.Current.CancellationToken);

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        AuditEvent revoked = harness.AuditSink.One(AuditEvents.CertificateRevoked);
        AssertEnvelope(revoked, CertificationAuthority, CertificateTemplate, "", "", "Revoked");
        Assert.Equal("CertificateKey", revoked.Field(AuditFieldNames.RevokedBy));
        Assert.Equal(client.AccountId, revoked.Field(AuditFieldNames.OrderingAccountId));
        Assert.Equal("Unspecified", revoked.Field(AuditFieldNames.Reason));
        Assert.Empty(harness.AuditSink.Of(AuditEvents.CertificationAuthorityRevocationFailed));
    }

    [Fact]
    public async Task A_revocation_the_Certification_Authority_refuses_is_an_Error_with_the_HRESULT_and_the_client_is_told_nothing_of_it()
    {
        using AcmeServerHarness harness = Harness();
        using AcmeTestClient client = new(harness);
        using ECDsa key = CertificateSigningRequests.NewKey();
        X509Certificate2 certificate = await client.ObtainCertificateAsync(harness, key, TestContext.Current.CancellationToken, DnsName);
        harness.CertificationAuthorityClient.RevokeFailure = new IOException("Access is denied.", unchecked((int)0x80070005));

        AcmeResponse response = await client.PostAsync(RevokeCertUrl, RevokePayload(certificate, reason: 1), TestContext.Current.CancellationToken);

        Assert.Equal(HttpStatusCode.InternalServerError, response.StatusCode);
        AuditEvent failed = harness.AuditSink.One(AuditEvents.CertificationAuthorityRevocationFailed);
        AssertEnvelope(failed, CertificationAuthority, CertificateTemplate, client.Key.Thumbprint, client.AccountId, "Failed");
        Assert.Equal(AuditEventSeverity.Error, failed.Severity);
        Assert.Equal(certificate.SerialNumber, failed.Field(AuditFieldNames.CertificateSerialNumber));
        Assert.Equal(IssuedCertificate.IssuerKeyIdentifierOf(certificate), failed.Field(AuditFieldNames.IssuerKeyIdentifier));
        Assert.Equal(IssuedCertificate.ThumbprintOf(certificate), failed.Field(AuditFieldNames.CertificateThumbprint));
        Assert.Equal("1", failed.Field(AuditFieldNames.ReasonCode));
        Assert.Equal("KeyCompromise", failed.Field(AuditFieldNames.Reason));
        Assert.Equal("OrderingAccount", failed.Field(AuditFieldNames.RevokedBy));
        Assert.Equal(client.AccountId, failed.Field(AuditFieldNames.OrderingAccountId));
        Assert.Equal("0x80070005", failed.Field(AuditFieldNames.HResult));
        Assert.Equal("Access is denied.", failed.Field(AuditFieldNames.ErrorMessage));
        Assert.DoesNotContain("0x80070005", response.Body);
        Assert.Empty(harness.AuditSink.Of(AuditEvents.CertificateRevoked));
    }

    [Fact]
    public async Task A_revocation_by_the_certificates_key_that_the_Certification_Authority_refuses_names_no_Account()
    {
        using AcmeServerHarness harness = Harness();
        using AcmeTestClient client = new(harness);
        using ECDsa key = CertificateSigningRequests.NewKey();
        X509Certificate2 certificate = await client.ObtainCertificateAsync(harness, key, TestContext.Current.CancellationToken, DnsName);
        using AcmeTestClient holder = new(harness, AcmeSigningKey.FromEcdsa(key));
        harness.CertificationAuthorityClient.RevokeFailure = new IOException("The RPC server is unavailable.", unchecked((int)0x800706BA));

        AcmeResponse response = await holder.PostAsync(RevokeCertUrl, RevokePayload(certificate, reason: 0), TestContext.Current.CancellationToken);

        Assert.Equal(HttpStatusCode.InternalServerError, response.StatusCode);
        AuditEvent failed = harness.AuditSink.One(AuditEvents.CertificationAuthorityRevocationFailed);
        AssertEnvelope(failed, CertificationAuthority, CertificateTemplate, "", "", "Failed");
        Assert.Equal("CertificateKey", failed.Field(AuditFieldNames.RevokedBy));
        Assert.Equal(client.AccountId, failed.Field(AuditFieldNames.OrderingAccountId));
        Assert.Equal("0x800706BA", failed.Field(AuditFieldNames.HResult));
    }

    [Fact]
    public async Task Revocation_by_an_Account_holding_Authorizations_for_every_name_says_so()
    {
        using AcmeServerHarness harness = Harness();
        using AcmeTestClient owner = new(harness);
        using AcmeTestClient other = new(harness);
        using ECDsa key = CertificateSigningRequests.NewKey();
        X509Certificate2 certificate = await owner.ObtainCertificateAsync(harness, key, TestContext.Current.CancellationToken, DnsName);
        await other.RegisterAsync(TestContext.Current.CancellationToken);
        await other.MakeReadyAsync(harness, TestContext.Current.CancellationToken, ("dns", DnsName));

        AcmeResponse response = await other.PostAsync(RevokeCertUrl, RevokePayload(certificate, reason: 5), TestContext.Current.CancellationToken);

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        AuditEvent revoked = harness.AuditSink.One(AuditEvents.CertificateRevoked);
        AssertEnvelope(revoked, CertificationAuthority, CertificateTemplate, other.Key.Thumbprint, other.AccountId, "Revoked");
        Assert.Equal("AuthorizedAccount", revoked.Field(AuditFieldNames.RevokedBy));
        Assert.Equal(owner.AccountId, revoked.Field(AuditFieldNames.OrderingAccountId));
        Assert.NotEqual(owner.AccountId, revoked.Field(AuditFieldNames.AccountId));
        Assert.Equal("5", revoked.Field(AuditFieldNames.ReasonCode));
        Assert.Equal("CessationOfOperation", revoked.Field(AuditFieldNames.Reason));
    }

    [Fact]
    public async Task Revocation_refused_for_a_certificate_with_no_Issuance_Record_is_recorded_with_the_key_that_asked()
    {
        using AcmeServerHarness harness = Harness();
        using ECDsa key = CertificateSigningRequests.NewKey();
        X509Certificate2 certificate = harness.CertificationAuthorityClient.IssueBesideAcme(
            CertificateSigningRequests.WithoutSubject(key, "intranet.example.test"));
        using AcmeTestClient holder = new(harness, AcmeSigningKey.FromEcdsa(key));

        await holder.PostAsync(RevokeCertUrl, RevokePayload(certificate, reason: 1), TestContext.Current.CancellationToken);

        AuditEvent refused = harness.AuditSink.One(AuditEvents.RevocationRefused);
        AssertEnvelope(refused, "", "", "", "", "Refused");
        Assert.Equal(AuditEventSeverity.Warning, refused.Severity);
        Assert.Equal(certificate.SerialNumber, refused.Field(AuditFieldNames.CertificateSerialNumber));
        Assert.Equal(IssuedCertificate.IssuerKeyIdentifierOf(certificate), refused.Field(AuditFieldNames.IssuerKeyIdentifier));
        Assert.Equal(IssuedCertificate.ThumbprintOf(certificate), refused.Field(AuditFieldNames.CertificateThumbprint));
        Assert.Equal(holder.Key.Thumbprint, refused.Field(AuditFieldNames.RequesterKeyThumbprint));
        Assert.Equal("NoIssuanceRecord", refused.Field(AuditFieldNames.Reason));
        Assert.Empty(harness.AuditSink.Of(AuditEvents.CertificateRevoked));
    }

    [Fact]
    public async Task A_registered_Account_presenting_a_certificate_with_no_Issuance_Record_is_named_in_the_refusal()
    {
        using AcmeServerHarness harness = Harness();
        using AcmeTestClient client = new(harness);
        await client.RegisterAsync(TestContext.Current.CancellationToken);
        using ECDsa key = CertificateSigningRequests.NewKey();
        X509Certificate2 certificate = harness.CertificationAuthorityClient.IssueBesideAcme(
            CertificateSigningRequests.WithoutSubject(key, "intranet.example.test"));

        await client.PostAsync(RevokeCertUrl, RevokePayload(certificate, reason: 1), TestContext.Current.CancellationToken);

        AuditEvent refused = harness.AuditSink.One(AuditEvents.RevocationRefused);
        AssertEnvelope(refused, "", "", client.Key.Thumbprint, client.AccountId, "Refused");
        Assert.Equal(client.Key.Thumbprint, refused.Field(AuditFieldNames.RequesterKeyThumbprint));
    }

    [Fact]
    public async Task Other_refusals_of_a_revocation_are_not_audited_because_nothing_about_trust_changed()
    {
        using AcmeServerHarness harness = Harness();
        using AcmeTestClient owner = new(harness);
        using AcmeTestClient stranger = new(harness);
        using ECDsa key = CertificateSigningRequests.NewKey();
        X509Certificate2 certificate = await owner.ObtainCertificateAsync(harness, key, TestContext.Current.CancellationToken, DnsName);
        await stranger.RegisterAsync(TestContext.Current.CancellationToken);

        AcmeResponse response = await stranger.PostAsync(RevokeCertUrl, RevokePayload(certificate, reason: 1), TestContext.Current.CancellationToken);

        Assert.Equal(HttpStatusCode.Forbidden, response.StatusCode);
        Assert.Empty(harness.AuditSink.Of(AuditEvents.RevocationRefused));
        Assert.Empty(harness.AuditSink.Of(AuditEvents.CertificateRevoked));
    }

    [Fact]
    public async Task A_Directory_Endpoint_becoming_and_ceasing_to_be_Servable_are_recorded_at_startup_and_at_each_refresh()
    {
        using AcmeServerHarness harness = Harness();
        using HttpClient client = harness.CreateClient();

        AuditEvent servable = harness.AuditSink.One(AuditEvents.PublishedTemplateServable);
        AssertEnvelope(servable, CertificationAuthority, CertificateTemplate, "", "", "Servable");
        Assert.Equal("startup", servable.Field(AuditFieldNames.CorrelationId));
        Assert.Equal("3", servable.Field(AuditFieldNames.TemplateRevision));

        harness.ActiveDirectory.Replace(new CertificateTemplateSpec(CertificateTemplate) { EnrollPermitted = false, MajorRevision = 3 });
        harness.Clock.Advance(TimeSpan.FromMinutes(5));
        await harness.RunAllCyclesAsync(TestContext.Current.CancellationToken);

        AuditEvent notServable = harness.AuditSink.One(AuditEvents.PublishedTemplateNotServable);
        AssertEnvelope(notServable, CertificationAuthority, CertificateTemplate, "", "", "NotServable");
        Assert.Equal(AuditEventSeverity.Warning, notServable.Severity);
        Assert.Matches("^[0-9a-f]{16}$", notServable.Field(AuditFieldNames.CorrelationId));
        Assert.Equal("EnrollPermissionMissing", notServable.Field(AuditFieldNames.Reason));
    }

    [Fact]
    public async Task A_Certification_Authority_entering_maintenance_mode_is_a_4001_per_Published_Template_naming_its_permission()
    {
        using AcmeServerHarness harness = Harness();
        using HttpClient client = harness.CreateClient();
        harness.ActiveDirectory.SetEnrollPermitted(CertificationAuthority, permitted: false);
        harness.Clock.Advance(TimeSpan.FromMinutes(5));
        await harness.RunAllCyclesAsync(TestContext.Current.CancellationToken);

        AuditEvent notServable = harness.AuditSink.One(AuditEvents.PublishedTemplateNotServable);
        AssertEnvelope(notServable, CertificationAuthority, CertificateTemplate, "", "", "NotServable");
        Assert.Equal("CertificationAuthorityEnrollPermissionMissing", notServable.Field(AuditFieldNames.Reason));
    }

    [Fact]
    public async Task The_database_passing_the_warning_threshold_is_a_Warning_and_reaching_the_limit_an_Error_each_once()
    {
        using AcmeServerHarness harness = Harness().WithSetting("Acme:Database:SizeLimitBytes", "1000");

        harness.DatabaseSize.UsedBytes = 850;
        await harness.RunAllCyclesAsync(TestContext.Current.CancellationToken);
        await harness.RunAllCyclesAsync(TestContext.Current.CancellationToken);
        harness.DatabaseSize.UsedBytes = 1000;
        await harness.RunAllCyclesAsync(TestContext.Current.CancellationToken);
        harness.DatabaseSize.UsedBytes = 100;
        await harness.RunAllCyclesAsync(TestContext.Current.CancellationToken);

        AuditEvent warning = harness.AuditSink.One(AuditEvents.DatabaseCapacityWarning);
        AssertEnvelope(warning, "", "", "", "", "Warning");
        Assert.Equal("850", warning.Field(AuditFieldNames.UsedBytes));
        Assert.Equal("1000", warning.Field(AuditFieldNames.LimitBytes));
        Assert.Equal("85.0", warning.Field(AuditFieldNames.Percentage));

        AuditEvent full = harness.AuditSink.One(AuditEvents.DatabaseCapacityFull);
        AssertEnvelope(full, "", "", "", "", "Full");
        Assert.Equal(AuditEventSeverity.Error, full.Severity);
        Assert.Equal("100.0", full.Field(AuditFieldNames.Percentage));
    }

    [Fact]
    public async Task The_database_leaving_its_limit_is_an_Information_5010_naming_when_it_went_full_and_never_a_second_5002()
    {
        using AcmeServerHarness harness = Harness().WithSetting("Acme:Database:SizeLimitBytes", "1000");

        harness.DatabaseSize.UsedBytes = 850;
        await harness.RunAllCyclesAsync(TestContext.Current.CancellationToken);
        harness.Clock.Advance(TimeSpan.FromMinutes(5));
        harness.DatabaseSize.UsedBytes = 1000;
        await harness.RunAllCyclesAsync(TestContext.Current.CancellationToken);
        harness.Clock.Advance(TimeSpan.FromMinutes(5));
        harness.DatabaseSize.UsedBytes = 900;
        await harness.RunAllCyclesAsync(TestContext.Current.CancellationToken);
        harness.Clock.Advance(TimeSpan.FromMinutes(5));
        harness.DatabaseSize.UsedBytes = 1000;
        await harness.RunAllCyclesAsync(TestContext.Current.CancellationToken);
        harness.Clock.Advance(TimeSpan.FromMinutes(5));
        harness.DatabaseSize.UsedBytes = 100;
        await harness.RunAllCyclesAsync(TestContext.Current.CancellationToken);

        Assert.Single(harness.AuditSink.Of(AuditEvents.DatabaseCapacityWarning));
        Assert.Equal(2, harness.AuditSink.Of(AuditEvents.DatabaseCapacityFull).Count);
        IReadOnlyList<AuditEvent> restored = harness.AuditSink.Of(AuditEvents.DatabaseCapacityRestored);
        Assert.Equal(2, restored.Count);

        AssertEnvelope(restored[0], "", "", "", "", "Restored");
        Assert.Equal(AuditEventSeverity.Informational, restored[0].Severity);
        Assert.Equal("900", restored[0].Field(AuditFieldNames.UsedBytes));
        Assert.Equal("1000", restored[0].Field(AuditFieldNames.LimitBytes));
        Assert.Equal("90.0", restored[0].Field(AuditFieldNames.Percentage));
        Assert.Equal("2026-03-01T12:05:00Z", restored[0].Field(AuditFieldNames.FullSince));

        Assert.Equal("100", restored[1].Field(AuditFieldNames.UsedBytes));
        Assert.Equal("10.0", restored[1].Field(AuditFieldNames.Percentage));
        Assert.Equal("2026-03-01T12:15:00Z", restored[1].Field(AuditFieldNames.FullSince));
    }

    [Fact]
    public async Task The_time_5010_names_is_the_first_measurement_at_the_limit_not_the_latest()
    {
        using AcmeServerHarness harness = Harness().WithSetting("Acme:Database:SizeLimitBytes", "1000");

        harness.DatabaseSize.UsedBytes = 1000;
        await harness.RunAllCyclesAsync(TestContext.Current.CancellationToken);
        harness.Clock.Advance(TimeSpan.FromMinutes(5));
        harness.DatabaseSize.UsedBytes = 1100;
        await harness.RunAllCyclesAsync(TestContext.Current.CancellationToken);
        harness.Clock.Advance(TimeSpan.FromMinutes(5));
        harness.DatabaseSize.UsedBytes = 900;
        await harness.RunAllCyclesAsync(TestContext.Current.CancellationToken);

        Assert.Empty(harness.AuditSink.Of(AuditEvents.DatabaseCapacityWarning));
        Assert.Equal("2026-03-01T12:00:00Z", harness.AuditSink.One(AuditEvents.DatabaseCapacityRestored).Field(AuditFieldNames.FullSince));
    }

    [Fact]
    public async Task A_node_that_was_never_at_the_limit_writes_no_5010_when_the_database_shrinks()
    {
        using AcmeServerHarness harness = Harness().WithSetting("Acme:Database:SizeLimitBytes", "1000");

        harness.DatabaseSize.UsedBytes = 850;
        await harness.RunAllCyclesAsync(TestContext.Current.CancellationToken);
        harness.DatabaseSize.UsedBytes = 100;
        await harness.RunAllCyclesAsync(TestContext.Current.CancellationToken);

        Assert.Single(harness.AuditSink.Of(AuditEvents.DatabaseCapacityWarning));
        Assert.Empty(harness.AuditSink.Of(AuditEvents.DatabaseCapacityRestored));
    }

    [Fact]
    public async Task A_failed_audit_write_never_fails_the_operation_it_describes()
    {
        // ADR 0009: by the time an issuance is audited the certificate already exists at the CA.
        using AcmeServerHarness harness = Harness();
        using AcmeTestClient client = new(harness);
        (AcmeResponse order, byte[] csr) = await ReadyOrderAsync(harness, client, TestContext.Current.CancellationToken);
        harness.AuditSink.ThrowOnWrite = new InvalidOperationException("the channel is not registered");

        AcmeResponse finalized = await client.FinalizeAsync(order, csr, TestContext.Current.CancellationToken);

        Assert.Equal(HttpStatusCode.OK, finalized.StatusCode);
        Assert.StartsWith("""{"status":"valid",""", finalized.Body);
        Assert.True(harness.Services.GetRequiredService<LoggingHealth>().AuditSink.IsDegraded);
    }
}
