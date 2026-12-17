using System.Formats.Asn1;
using System.Globalization;
using System.Net;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using TameMyCerts.Acme.Domain.Auditing;
using TameMyCerts.Acme.Domain.BackgroundWork;
using TameMyCerts.Acme.Domain.Issuance;
using TameMyCerts.Acme.Persistence.Stores;
using TameMyCerts.Acme.Server.Tests.Fakes;
using TameMyCerts.Acme.Server.Tests.Harness;

namespace TameMyCerts.Acme.Server.Tests.Endpoints;

/// <summary>
/// Finalization and issuance: a client finalizes a ready Order with its CSR, the ACME Server
/// submits it to the Certification Authority under its own Enrollment Identity (ADR 0001), verifies
/// what came back (ADR 0014), and hands over the chain. The Certification Authority is faked at the
/// port; everything above it runs for real.
/// </summary>
public sealed class IssuanceTests
{
    private const string DnsName = "www.example.test";
    private const string ConfigurationString = "ca.example.test\\CONTOSO-ISSUING-CA";

    private static AcmeServerHarness Harness() =>
        new AcmeServerHarness().WithCertificationAuthority(
            "CONTOSO-ISSUING-CA",
            new CertificateTemplateSpec("AcmeWebServer") { MajorRevision = 3 });

    private static string Pem(X509Certificate2 certificate) => PemEncoding.WriteString("CERTIFICATE", certificate.RawData);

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

    [Fact]
    public async Task A_ready_Order_is_finalized_with_200_and_the_chain_is_delivered_leaf_first_without_the_root()
    {
        // At least one client treats any success code other than 200 on finalize as a hard failure.
        using AcmeServerHarness harness = Harness();
        using AcmeTestClient client = new(harness);
        (AcmeResponse order, byte[] csr) = await ReadyOrderAsync(harness, client, TestContext.Current.CancellationToken);

        AcmeResponse finalized = await client.FinalizeAsync(order, csr, TestContext.Current.CancellationToken);
        AcmeResponse polled = await client.PostAsync(order.Location!, "", TestContext.Current.CancellationToken);
        string certificateUrl = RawJson.Text(polled.Body, "certificate");
        AcmeResponse chain = await client.PostAsync(certificateUrl, "", TestContext.Current.CancellationToken);

        Assert.Equal(HttpStatusCode.OK, finalized.StatusCode);
        Assert.Equal("application/json", finalized.ContentType);
        Assert.Equal(order.Location, finalized.Location);
        Assert.Matches("^https://acme[.]example[.]test/acme/cert/[0-9a-f]{32}$", certificateUrl);
        Assert.Equal(
            $$"""{"status":"valid","expires":"2026-03-08T12:00:00Z","identifiers":[{"type":"dns","value":"www.example.test"}],"authorizations":["{{RawJson.Strings(order.Body, "authorizations").Single()}}"],"finalize":"{{RawJson.Text(order.Body, "finalize")}}","certificate":"{{certificateUrl}}","profile":"AcmeWebServer"}""",
            finalized.Body);
        Assert.Equal(finalized.Body, polled.Body);

        X509Certificate2 issued = Assert.Single(harness.CertificationAuthorityClient.Issued);
        Assert.Equal(HttpStatusCode.OK, chain.StatusCode);
        Assert.Equal("application/pem-certificate-chain", chain.ContentType);
        Assert.Equal(Pem(issued) + "\n" + Pem(harness.CertificationAuthorityClient.IssuingCertificate) + "\n", chain.Body);
        Assert.Equal([AcmeTestClient.IndexLink], chain.Links);
    }

    [Fact]
    public async Task A_certificate_whose_basic_constraints_say_it_is_not_a_CA_is_delivered()
    {
        // ADR 0014: only cA TRUE is refused; a template that writes basic constraints for an end
        // entity, as some do, is not a mismatch.
        using AcmeServerHarness harness = Harness();
        using AcmeTestClient client = new(harness);
        (AcmeResponse order, byte[] csr) = await ReadyOrderAsync(harness, client, TestContext.Current.CancellationToken);
        harness.CertificationAuthorityClient.BasicConstraints = new X509BasicConstraintsExtension(false, false, 0, true);

        AcmeResponse finalized = await client.FinalizeAsync(order, csr, TestContext.Current.CancellationToken);

        Assert.Equal(HttpStatusCode.OK, finalized.StatusCode);
        Assert.StartsWith("""{"status":"valid",""", finalized.Body);
        X509Certificate2 issued = Assert.Single(harness.CertificationAuthorityClient.Issued);
        Assert.False(issued.Extensions.OfType<X509BasicConstraintsExtension>().Single().CertificateAuthority);
        Assert.Empty(harness.CertificationAuthorityClient.Revocations);
        Assert.Empty(harness.AuditSink.Of(AuditEvents.IssuedCertificateVerificationFailed));
    }

    [Theory]
    [InlineData("CN=WWW.Example.Test")]
    [InlineData("O=Contoso, OU=Web")]
    [InlineData("")]
    public async Task A_certificate_whose_common_name_repeats_an_Identifier_or_is_absent_is_delivered(string subject)
    {
        // ADR 0014: the Certification Authority may write a subject of its own; a common name that
        // names one of the Order's Identifiers, in any case, or none at all, is not a mismatch.
        using AcmeServerHarness harness = Harness();
        using AcmeTestClient client = new(harness);
        (AcmeResponse order, byte[] csr) = await ReadyOrderAsync(harness, client, TestContext.Current.CancellationToken);
        harness.CertificationAuthorityClient.Subject = new X500DistinguishedName(subject);

        AcmeResponse finalized = await client.FinalizeAsync(order, csr, TestContext.Current.CancellationToken);

        Assert.Equal(HttpStatusCode.OK, finalized.StatusCode);
        Assert.StartsWith("""{"status":"valid",""", finalized.Body);
        X509Certificate2 issued = Assert.Single(harness.CertificationAuthorityClient.Issued);
        Assert.Equal(new X500DistinguishedName(subject).RawData, issued.SubjectName.RawData);
        Assert.Empty(harness.CertificationAuthorityClient.Revocations);
        Assert.Empty(harness.AuditSink.Of(AuditEvents.IssuedCertificateVerificationFailed));
    }

    [Theory]
    [InlineData("ES256")]
    [InlineData("RS256")]
    public async Task The_CSR_is_forwarded_byte_for_byte_with_no_subject_and_no_common_name_because_certbot_sends_exactly_those(string keyKind)
    {
        // ADR 0001: the CSR is signed by a key the ACME Server does not hold, so it cannot be
        // amended, and ADCS accepts one with no subject at all despite what MS-WCCE says. The key
        // picks the template: an RSA key goes to the RSA template beside the default one.
        using AcmeServerHarness harness = Harness();
        harness.ActiveDirectory.Publish("CONTOSO-ISSUING-CA", new CertificateTemplateSpec("AcmeWebServerRsa").ForRsa());
        using AcmeTestClient client = new(harness);
        await client.RegisterAsync(TestContext.Current.CancellationToken);
        AcmeResponse order = await client.MakeReadyAsync(harness, TestContext.Current.CancellationToken, ("dns", DnsName));
        using AsymmetricAlgorithm key = keyKind is "RS256" ? CertificateSigningRequests.NewRsaKey() : CertificateSigningRequests.NewKey();
        byte[] csr = CertificateSigningRequests.WithoutSubject(key, DnsName);

        AcmeResponse finalized = await client.FinalizeAsync(order, csr, TestContext.Current.CancellationToken);

        Assert.Equal(HttpStatusCode.OK, finalized.StatusCode);
        CertificateSubmission submission = Assert.Single(harness.CertificationAuthorityClient.Submissions);
        Assert.Equal(csr, submission.CertificateSigningRequestDer);
        Assert.Equal(keyKind is "RS256" ? "AcmeWebServerRsa" : "AcmeWebServer", submission.CertificateTemplateName);
        Assert.Equal(ConfigurationString, submission.ConfigurationString);
    }

    [Fact]
    public async Task No_alternate_chain_is_linked_because_an_unresolvable_alternate_is_fatal_to_at_least_one_client()
    {
        // There is one chain to offer, and RFC 8555 §7.4.2's rel="alternate" link would only be
        // followed to a 404 that ends the run for at least one client.
        using AcmeServerHarness harness = Harness();
        using AcmeTestClient client = new(harness);
        (AcmeResponse order, byte[] csr) = await ReadyOrderAsync(harness, client, TestContext.Current.CancellationToken);
        AcmeResponse finalized = await client.FinalizeAsync(order, csr, TestContext.Current.CancellationToken);

        AcmeResponse chain = await client.PostAsync(RawJson.Text(finalized.Body, "certificate"), "", TestContext.Current.CancellationToken);

        Assert.Equal(HttpStatusCode.OK, chain.StatusCode);
        Assert.DoesNotContain(chain.Links, link => link.Contains("rel=\"alternate\"", StringComparison.Ordinal));
    }

    [Fact]
    public async Task The_Order_is_processing_while_the_submission_is_in_flight_because_the_intent_is_written_before_the_CA_is_called()
    {
        // The intent row is the only forensic record should the process die mid-submission; a
        // poll during the round trip sees it as the processing state.
        using AcmeServerHarness harness = Harness();
        using AcmeTestClient client = new(harness);
        (AcmeResponse order, byte[] csr) = await ReadyOrderAsync(harness, client, TestContext.Current.CancellationToken);
        string? duringSubmission = null;
        harness.CertificationAuthorityClient.WhileSubmitting = async _ =>
            duringSubmission = (await client.PostAsync(order.Location!, "", TestContext.Current.CancellationToken)).Body;

        AcmeResponse finalized = await client.FinalizeAsync(order, csr, TestContext.Current.CancellationToken);

        Assert.StartsWith("""{"status":"processing","expires":"2026-03-08T12:00:00Z",""", duringSubmission);
        Assert.DoesNotContain("certificate", duringSubmission);
        Assert.DoesNotContain("error", duringSubmission);
        Assert.StartsWith("""{"status":"valid",""", finalized.Body);
    }

    [Fact]
    public async Task A_processing_Order_tells_a_client_polling_it_when_to_look_again_by_POST_as_GET_and_by_GET()
    {
        // RFC 8555 §7.4: the server MAY send Retry-After while the Order is processing, so that a
        // client polling alongside its own finalize, or an Order whose submission was orphaned,
        // is not polled at whatever pace the client picks. Once the Order is valid there is
        // nothing to wait for.
        using AcmeServerHarness harness = Harness();
        using AcmeTestClient client = new(harness);
        (AcmeResponse order, byte[] csr) = await ReadyOrderAsync(harness, client, TestContext.Current.CancellationToken);
        AcmeResponse? posted = null;
        HttpResponseMessage? got = null;
        harness.CertificationAuthorityClient.WhileSubmitting = async _ =>
        {
            posted = await client.PostAsync(order.Location!, "", TestContext.Current.CancellationToken);
            got = await client.Http.GetAsync(order.Location, TestContext.Current.CancellationToken);
        };

        AcmeResponse finalized = await client.FinalizeAsync(order, csr, TestContext.Current.CancellationToken);
        AcmeResponse polledAfter = await client.PostAsync(order.Location!, "", TestContext.Current.CancellationToken);

        Assert.StartsWith("""{"status":"processing",""", posted!.Body);
        Assert.Equal("3", posted.Header("Retry-After"));
        Assert.StartsWith("""{"status":"processing",""", await got!.Content.ReadAsStringAsync(TestContext.Current.CancellationToken));
        Assert.Equal(["3"], got.Headers.GetValues("Retry-After"));
        Assert.StartsWith("""{"status":"valid",""", finalized.Body);
        Assert.Null(finalized.Header("Retry-After"));
        Assert.Null(polledAfter.Header("Retry-After"));
        got.Dispose();
    }

    [Fact]
    public async Task An_Issuance_Record_links_the_certificate_to_the_Account_the_Template_Revision_and_the_CA_coordinates()
    {
        // The record is what revocation, renewal information and retrieval from the CA will read
        // (ADR 0004, ADR 0012, ADR 0022). Until those resources exist it is observed through the
        // store, which is the one interface it has.
        using AcmeServerHarness harness = Harness();
        using AcmeTestClient client = new(harness);
        (AcmeResponse order, byte[] csr) = await ReadyOrderAsync(harness, client, TestContext.Current.CancellationToken);

        AcmeResponse finalized = await client.FinalizeAsync(order, csr, TestContext.Current.CancellationToken);

        string certificateUrl = RawJson.Text(finalized.Body, "certificate");
        await using AsyncServiceScope scope = harness.Services.CreateAsyncScope();
        IssuanceRecord? record = await scope.ServiceProvider
            .GetRequiredService<IssuanceRecordStore>()
            .FindByIdAsync(certificateUrl[(certificateUrl.LastIndexOf('/') + 1)..], TestContext.Current.CancellationToken);
        CachedChain? cachedChain = await scope.ServiceProvider
            .GetRequiredService<IssuanceRecordStore>()
            .FindCachedChainAsync(certificateUrl[(certificateUrl.LastIndexOf('/') + 1)..], TestContext.Current.CancellationToken);
        X509Certificate2 issued = Assert.Single(harness.CertificationAuthorityClient.Issued);

        Assert.NotNull(record);
        Assert.Equal(client.AccountUrl![(client.AccountUrl!.LastIndexOf('/') + 1)..], record.AccountId);
        Assert.Equal(order.Location![(order.Location!.LastIndexOf('/') + 1)..], record.OrderId);
        Assert.Equal("CONTOSO-ISSUING-CA", record.CertificationAuthorityName);
        Assert.Equal("AcmeWebServer", record.CertificateTemplateName);
        Assert.Equal(3, record.TemplateRevision);
        Assert.Equal(ConfigurationString, record.ConfigurationString);
        Assert.Equal(4711, record.RequestId);
        Assert.Equal(issued.SerialNumber, record.SerialNumber);
        Assert.Equal(
            harness.CertificationAuthorityClient.IssuingCertificate.Extensions.OfType<X509SubjectKeyIdentifierExtension>().Single().SubjectKeyIdentifier,
            record.IssuerKeyIdentifier);
        Assert.Equal(Convert.ToHexStringLower(SHA256.HashData(csr)), record.CsrHash);
        Assert.Equal(new DateTime(2026, 3, 1, 12, 0, 0, DateTimeKind.Utc), record.IssuedAtUtc);
        Assert.Equal(new DateTime(2027, 3, 1, 12, 0, 0, DateTimeKind.Utc), record.NotAfterUtc);
        Assert.Equal(issued.RawData, cachedChain?.Certificate);
        Assert.Equal(SHA256.HashData(harness.CertificationAuthorityClient.IssuingCertificate.RawData), cachedChain?.ChainCertificateThumbprints);
    }

    [Theory]
    [InlineData(2)]
    [InlineData(3)]
    public async Task The_Issuance_Record_keeps_the_Template_Revision_the_certificate_states_rather_than_the_one_discovery_holds(int statedRevision)
    {
        // ADR 0012: a Certification Authority that has not yet seen the template's latest change
        // issues from the older revision and says so in the certificate, which is what
        // autoenrollment compares. Recording discovery's newer revision would never advise the
        // certificate again.
        using AcmeServerHarness harness = Harness();
        harness.CertificationAuthorityClient.AdditionalExtension = TemplateExtensionStating(statedRevision);
        using AcmeTestClient client = new(harness);
        (AcmeResponse order, byte[] csr) = await ReadyOrderAsync(harness, client, TestContext.Current.CancellationToken);

        AcmeResponse finalized = await client.FinalizeAsync(order, csr, TestContext.Current.CancellationToken);

        string certificateUrl = RawJson.Text(finalized.Body, "certificate");
        await using AsyncServiceScope scope = harness.Services.CreateAsyncScope();
        IssuanceRecord? record = await scope.ServiceProvider
            .GetRequiredService<IssuanceRecordStore>()
            .FindByIdAsync(certificateUrl[(certificateUrl.LastIndexOf('/') + 1)..], TestContext.Current.CancellationToken);
        Assert.Equal(statedRevision, record!.TemplateRevision);
        Assert.Equal(
            statedRevision.ToString(CultureInfo.InvariantCulture),
            harness.AuditSink.One(AuditEvents.CertificateIssued).Field(AuditFieldNames.TemplateRevision));
    }

    [Fact]
    public async Task A_certificate_stating_another_Template_Revision_than_discovery_holds_is_logged_with_both()
    {
        // The administrator's one hint that a Certification Authority or discovery is behind a
        // template change (ADR 0012).
        using AcmeServerHarness harness = Harness().WithSetting("Logging:LogLevel:Default", "Information");
        harness.CertificationAuthorityClient.AdditionalExtension = TemplateExtensionStating(2);
        using AcmeTestClient client = new(harness);
        (AcmeResponse order, byte[] csr) = await ReadyOrderAsync(harness, client, TestContext.Current.CancellationToken);

        await client.FinalizeAsync(order, csr, TestContext.Current.CancellationToken);

        X509Certificate2 issued = Assert.Single(harness.CertificationAuthorityClient.Issued);
        string orderId = order.Location![(order.Location!.LastIndexOf('/') + 1)..];
        LogCaptureEntry line = Assert.Single(harness.Log.Entries, entry => entry.Message.Contains("while discovery holds revision", StringComparison.Ordinal));
        Assert.Equal(LogLevel.Information, line.Level);
        Assert.Equal(
            $"Certification Authority CONTOSO-ISSUING-CA issued certificate {issued.SerialNumber} (request 4711) for Order {orderId} " +
            "from revision 2 of Certificate Template AcmeWebServer, while discovery holds revision 3. The Issuance Record keeps the " +
            "revision the certificate states, so renewal information compares that one. The Certification Authority or discovery " +
            "has not yet seen the template's latest change.",
            line.Message);
    }

    [Fact]
    public async Task A_certificate_stating_the_Template_Revision_discovery_holds_logs_no_difference()
    {
        using AcmeServerHarness harness = Harness().WithSetting("Logging:LogLevel:Default", "Information");
        harness.CertificationAuthorityClient.AdditionalExtension = TemplateExtensionStating(3);
        using AcmeTestClient client = new(harness);
        (AcmeResponse order, byte[] csr) = await ReadyOrderAsync(harness, client, TestContext.Current.CancellationToken);

        await client.FinalizeAsync(order, csr, TestContext.Current.CancellationToken);

        Assert.Single(harness.CertificationAuthorityClient.Issued);
        Assert.DoesNotContain(harness.Log.Entries, entry => entry.Message.Contains("while discovery holds revision", StringComparison.Ordinal));
    }

    /// <summary>The certificate template extension autoenrollment reads, naming AcmeWebServer at the given major revision.</summary>
    private static X509Extension TemplateExtensionStating(int majorRevision)
    {
        AsnWriter writer = new(AsnEncodingRules.DER);

        using (writer.PushSequence())
        {
            writer.WriteObjectIdentifier(TestOids.For("AcmeWebServer"));
            writer.WriteInteger(majorRevision);
            writer.WriteInteger(0);
        }

        return new X509Extension("1.3.6.1.4.1.311.21.7", writer.Encode(), false);
    }

    [Theory]
    [InlineData("no subject alternative names", "its subject alternative names are none but the Order is for www.example.test")]
    [InlineData("a name the Order never covered", "its subject alternative names are evil.example.test, www.example.test but the Order is for www.example.test")]
    [InlineData("a common name the Order never covered", "its common name 'evil.example.test' is not among the Order's Identifiers")]
    [InlineData("several common names", "its subject has more than one common name")]
    [InlineData("another key", "its public key is not the key in the CSR")]
    [InlineData("a name of another kind", "its subject alternative names include a name of a kind other than a DNS name or an IP address, which this ACME Server cannot certify")]
    [InlineData("a serial number longer than RFC 5280 allows", "its serial number is 21 octets long, more than the 20 RFC 5280 allows")]
    [InlineData("an authority key identifier longer than the record holds", "its authority key identifier is 65 octets long, more than the 64 this ACME Server records")]
    [InlineData("basic constraints that make it a CA certificate", "its basic constraints make it a CA certificate")]
    [InlineData("non-critical basic constraints that make it a CA certificate", "its basic constraints make it a CA certificate")]
    [InlineData("the obsolete subject alternative name extension", "its subject alternative names include the obsolete extension 2.5.29.7 (szOID_SUBJECT_ALT_NAME), which Windows can read names from but this ACME Server does not: only the extension 2.5.29.17 may carry them")]
    public async Task A_certificate_that_does_not_match_what_was_ordered_fails_the_Order_and_is_revoked(string fault, string mismatch)
    {
        // ADR 0014: the CA writes the certificate, not the client, and a valid certificate with
        // the wrong names is worse than a failed Order.
        using AcmeServerHarness harness = Harness();
        using AcmeTestClient client = new(harness);
        (AcmeResponse order, byte[] csr) = await ReadyOrderAsync(harness, client, TestContext.Current.CancellationToken);

        switch (fault)
        {
            case "no subject alternative names":
                harness.CertificationAuthorityClient.OmitSubjectAlternativeNames = true;
                break;
            case "a name the Order never covered":
                harness.CertificationAuthorityClient.AdditionalDnsName = "evil.example.test";
                break;
            case "a common name the Order never covered":
                harness.CertificationAuthorityClient.Subject = new X500DistinguishedName("O=Contoso, CN=evil.example.test");
                break;
            case "several common names":
                harness.CertificationAuthorityClient.Subject = new X500DistinguishedName("CN=www.example.test, CN=www.example.test");
                break;
            case "a name of another kind":
                harness.CertificationAuthorityClient.AdditionalEmailAddress = "admin@example.test";
                break;
            case "a serial number longer than RFC 5280 allows":
                harness.CertificationAuthorityClient.SerialNumberOctets = 21;
                break;
            case "an authority key identifier longer than the record holds":
                harness.CertificationAuthorityClient.AuthorityKeyIdentifierOctets = 65;
                break;
            case "basic constraints that make it a CA certificate":
                harness.CertificationAuthorityClient.BasicConstraints = new X509BasicConstraintsExtension(true, false, 0, true);
                break;
            case "non-critical basic constraints that make it a CA certificate":
                harness.CertificationAuthorityClient.BasicConstraints = new X509BasicConstraintsExtension(true, false, 0, false);
                break;
            case "the obsolete subject alternative name extension":
                SubjectAlternativeNameBuilder legacy = new();
                legacy.AddUserPrincipalName("administrator@corp.example.test");
                harness.CertificationAuthorityClient.AdditionalExtension = new X509Extension("2.5.29.7", legacy.Build().RawData, false);
                break;
            default:
                harness.CertificationAuthorityClient.IssueForAnotherKey = true;
                break;
        }

        AcmeResponse finalized = await client.FinalizeAsync(order, csr, TestContext.Current.CancellationToken);
        AcmeResponse polled = await client.PostAsync(order.Location!, "", TestContext.Current.CancellationToken);

        const string detail = "The Certification Authority denied the request.";
        Assert.Equal(HttpStatusCode.Forbidden, finalized.StatusCode);
        Assert.Equal(
            $$"""{"type":"https://docs.tamemycerts.com/acme-server/problems/certificationAuthorityDenied","detail":"{{detail}}","status":403}""",
            finalized.Body);
        Assert.StartsWith("""{"status":"invalid","expires":"2026-03-08T12:00:00Z",""", polled.Body);
        Assert.EndsWith(
            $$$""","error":{"type":"https://docs.tamemycerts.com/acme-server/problems/certificationAuthorityDenied","detail":"{{{detail}}}"},"profile":"AcmeWebServer"}""",
            polled.Body);
        Assert.DoesNotContain("\"certificate\":", polled.Body);
        X509Certificate2 issued = Assert.Single(harness.CertificationAuthorityClient.Issued);
        Assert.Equal(
            [(ConfigurationString, issued.SerialNumber, RevocationReason.Unspecified)],
            harness.CertificationAuthorityClient.Revocations);
        Assert.Equal(mismatch, harness.AuditSink.One(AuditEvents.IssuedCertificateVerificationFailed).Field(AuditFieldNames.Mismatch));
        LogCaptureEntry logged = Assert.Single(harness.Log.Entries, entry => entry.Message.Contains("does not match what was ordered", StringComparison.Ordinal));
        Assert.Equal(LogLevel.Error, logged.Level);
        Assert.StartsWith(
            $"Certification Authority CONTOSO-ISSUING-CA issued certificate {issued.SerialNumber} (request 4711) for Order {OrderIdOf(order)} that does not match what was ordered: {mismatch}.",
            logged.Message,
            StringComparison.Ordinal);
    }

    [Fact]
    public async Task When_revoking_a_mismatched_certificate_fails_the_Order_still_fails_with_the_same_denial()
    {
        using AcmeServerHarness harness = Harness();
        using AcmeTestClient client = new(harness);
        (AcmeResponse order, byte[] csr) = await ReadyOrderAsync(harness, client, TestContext.Current.CancellationToken);
        harness.CertificationAuthorityClient.OmitSubjectAlternativeNames = true;
        harness.CertificationAuthorityClient.RevokeFailure = new InvalidOperationException("Access is denied.");

        AcmeResponse finalized = await client.FinalizeAsync(order, csr, TestContext.Current.CancellationToken);
        AcmeResponse polled = await client.PostAsync(order.Location!, "", TestContext.Current.CancellationToken);

        Assert.Equal(HttpStatusCode.Forbidden, finalized.StatusCode);
        Assert.Equal(
            """{"type":"https://docs.tamemycerts.com/acme-server/problems/certificationAuthorityDenied","detail":"The Certification Authority denied the request.","status":403}""",
            finalized.Body);
        Assert.StartsWith("""{"status":"invalid",""", polled.Body);
        Assert.EndsWith(
            ""","error":{"type":"https://docs.tamemycerts.com/acme-server/problems/certificationAuthorityDenied","detail":"The Certification Authority denied the request."},"profile":"AcmeWebServer"}""",
            polled.Body);
        Assert.Empty(harness.CertificationAuthorityClient.Revocations);

        // A valid certificate left behind at the CA: the administrator is told to revoke it.
        X509Certificate2 issued = Assert.Single(harness.CertificationAuthorityClient.Issued);
        LogCaptureEntry notRevoked = Assert.Single(harness.Log.Entries, entry => entry.Message.Contains("must be revoked by hand", StringComparison.Ordinal));
        Assert.Equal(LogLevel.Error, notRevoked.Level);
        Assert.Equal(
            $"Revoking certificate {issued.SerialNumber} at Certification Authority CONTOSO-ISSUING-CA failed. It stays valid there and must be revoked by hand.",
            notRevoked.Message);
        Assert.Contains("Access is denied.", notRevoked.Exception, StringComparison.Ordinal);
    }

    [Fact]
    public async Task A_denial_surfaces_the_CA_s_own_message_and_fails_the_Order_with_no_resubmission()
    {
        // ADR 0003 and ADR 0061: policy is the CA's, and its verdict is the client's only signal.
        const string message = "The request was denied by a certificate manager or CA administrator. 0x80094014 (-2146877420 CERTSRV_E_ADMIN_DENIED_REQUEST)";
        using AcmeServerHarness harness = Harness();
        using AcmeTestClient client = new(harness);
        (AcmeResponse order, byte[] csr) = await ReadyOrderAsync(harness, client, TestContext.Current.CancellationToken);
        harness.CertificationAuthorityClient.NextResult = CertificateSubmissionResult.Denied(4712, message, lastStatus: 0);

        AcmeResponse finalized = await client.FinalizeAsync(order, csr, TestContext.Current.CancellationToken);
        AcmeResponse polled = await client.PostAsync(order.Location!, "", TestContext.Current.CancellationToken);
        AcmeResponse again = await client.FinalizeAsync(order, csr, TestContext.Current.CancellationToken);

        Assert.Equal(HttpStatusCode.Forbidden, finalized.StatusCode);
        Assert.Equal("application/problem+json", finalized.ContentType);
        Assert.Equal(
            $$"""{"type":"https://docs.tamemycerts.com/acme-server/problems/certificationAuthorityDenied","detail":"The Certification Authority denied the request: {{message}}","status":403}""",
            finalized.Body);
        Assert.StartsWith("""{"status":"invalid",""", polled.Body);
        Assert.EndsWith(
            $$$""","error":{"type":"https://docs.tamemycerts.com/acme-server/problems/certificationAuthorityDenied","detail":"The Certification Authority denied the request: {{{message}}}"},"profile":"AcmeWebServer"}""",
            polled.Body);
        Assert.Equal(
            """{"type":"urn:ietf:params:acme:error:orderNotReady","detail":"The Order is invalid; only a ready Order can be finalized. Poll the Order for its outcome, or place a new one.","status":403}""",
            again.Body);
        Assert.Single(harness.CertificationAuthorityClient.Submissions);
    }

    [Fact]
    public async Task An_error_disposition_fails_the_Order_with_the_CA_s_message()
    {
        using AcmeServerHarness harness = Harness().WithSetting("Logging:LogLevel:Default", "Information");
        using AcmeTestClient client = new(harness);
        (AcmeResponse order, byte[] csr) = await ReadyOrderAsync(harness, client, TestContext.Current.CancellationToken);
        harness.CertificationAuthorityClient.NextResult = CertificateSubmissionResult.Failed(0, "The request is missing required signature policy information. 0x80094808", lastStatus: 0);

        AcmeResponse finalized = await client.FinalizeAsync(order, csr, TestContext.Current.CancellationToken);
        AcmeResponse polled = await client.PostAsync(order.Location!, "", TestContext.Current.CancellationToken);

        Assert.Equal(HttpStatusCode.InternalServerError, finalized.StatusCode);
        Assert.Equal(
            """{"type":"urn:ietf:params:acme:error:serverInternal","detail":"The Certification Authority failed the request. An administrator of this ACME Server can see the cause in its Readiness Report and Diagnostic Log. Place a new Order.","status":500}""",
            finalized.Body);
        Assert.StartsWith("""{"status":"invalid",""", polled.Body);

        // The client is told to ask; the administrator is told what the CA said, once.
        LogCaptureEntry failed = Assert.Single(harness.Log.Entries, entry => entry.Message.Contains(" failed request ", StringComparison.Ordinal));
        Assert.Equal(LogLevel.Error, failed.Level);
        Assert.Equal(
            $"Certification Authority CONTOSO-ISSUING-CA failed request 0 for Order {OrderIdOf(order)}: The request is missing required signature policy information. 0x80094808",
            failed.Message);
        Assert.DoesNotContain(harness.Log.Entries, entry => entry.Message.Contains("was answered 500", StringComparison.Ordinal));
    }

    private static string OrderIdOf(AcmeResponse order) => order.Location![(order.Location!.LastIndexOf('/') + 1)..];

    [Fact]
    public async Task A_CA_that_refuses_the_Enrollment_Identity_is_named_in_the_Diagnostic_Log_with_its_reason()
    {
        using AcmeServerHarness harness = Harness();
        using AcmeTestClient client = new(harness);
        (AcmeResponse order, byte[] csr) = await ReadyOrderAsync(harness, client, TestContext.Current.CancellationToken);
        harness.CertificationAuthorityClient.SubmitFailure = new EnrollmentRefusedException("Denied by the CA's security settings.", unchecked((int)0x80094011), null);

        AcmeResponse finalized = await client.FinalizeAsync(order, csr, TestContext.Current.CancellationToken);

        Assert.Equal(HttpStatusCode.Forbidden, finalized.StatusCode);
        LogCaptureEntry refused = Assert.Single(harness.Log.Entries, entry => entry.Message.Contains("refused to let this ACME Server submit", StringComparison.Ordinal));
        Assert.Equal(LogLevel.Warning, refused.Level);
        Assert.Equal(
            $"Certification Authority CONTOSO-ISSUING-CA refused to let this ACME Server submit Order {OrderIdOf(order)} (CSR hash " +
            $"{Convert.ToHexStringLower(SHA256.HashData(csr))}): Denied by the CA's security settings. The next Certification Authority " +
            "publishing the Certificate Template is tried, if there is one; this one stays reachable.",
            refused.Message);
    }

    [Fact]
    public async Task An_unreachable_CA_leaves_the_Order_ready_and_answers_503_so_that_the_same_finalize_can_be_sent_again()
    {
        // Nothing reached the Certification Authority (ADR 0061), so no certificate can exist
        // there and ADR 0061's duplicate-issuance reason for failing the Order does not apply.
        using AcmeServerHarness harness = Harness();
        using AcmeTestClient client = new(harness);
        (AcmeResponse order, byte[] csr) = await ReadyOrderAsync(harness, client, TestContext.Current.CancellationToken);
        harness.CertificationAuthorityClient.SubmitFailure = new CertificationAuthorityUnreachableException("The RPC server is unavailable. 0x800706BA");

        AcmeResponse unavailable = await client.FinalizeAsync(order, csr, TestContext.Current.CancellationToken);
        AcmeResponse polled = await client.PostAsync(order.Location!, "", TestContext.Current.CancellationToken);
        harness.CertificationAuthorityClient.SubmitFailure = null;
        AcmeResponse retried = await client.FinalizeAsync(order, csr, TestContext.Current.CancellationToken);

        Assert.Equal(HttpStatusCode.ServiceUnavailable, unavailable.StatusCode);
        Assert.Equal("application/problem+json", unavailable.ContentType);
        Assert.Equal("60", unavailable.Header("Retry-After"));
        Assert.Equal(
            """{"type":"urn:ietf:params:acme:error:serverInternal","detail":"No Certification Authority could be reached. An administrator of this ACME Server can see the cause in its Readiness Report and Diagnostic Log. The Order is still ready; send the same finalize request again. Retry after 60 seconds.","status":503}""",
            unavailable.Body);
        Assert.StartsWith("""{"status":"ready",""", polled.Body);
        Assert.DoesNotContain("\"error\"", polled.Body);
        Assert.Equal(HttpStatusCode.OK, retried.StatusCode);
        Assert.StartsWith("""{"status":"valid",""", retried.Body);
        Assert.Single(harness.CertificationAuthorityClient.Issued);
        Assert.Empty(harness.AuditSink.Of(AuditEvents.CertificationAuthorityDenied));

        // The cause is for the administrator, with the exception: the client was told only to ask.
        LogCaptureEntry failed = Assert.Single(harness.Log.Entries, entry => entry.Message.StartsWith("Submitting Order", StringComparison.Ordinal));
        Assert.Equal(LogLevel.Error, failed.Level);
        Assert.StartsWith(
            $"Submitting Order {OrderIdOf(order)} to Certification Authority CONTOSO-ISSUING-CA failed. CSR hash {Convert.ToHexStringLower(SHA256.HashData(csr))}.",
            failed.Message,
            StringComparison.Ordinal);
        Assert.Contains("0x800706BA", failed.Exception, StringComparison.Ordinal);
    }

    [Fact]
    public async Task A_submission_failing_in_a_way_that_may_have_reached_the_CA_fails_the_Order_with_the_message_it_had()
    {
        // Only a failure known to have been undelivered can leave the Order ready; anything else
        // may have left a request at the Certification Authority, and ADR 0061 applies: the Order
        // fails as a submission whose outcome was never recorded.
        using AcmeServerHarness harness = Harness();
        using AcmeTestClient client = new(harness);
        (AcmeResponse order, byte[] csr) = await ReadyOrderAsync(harness, client, TestContext.Current.CancellationToken);
        harness.CertificationAuthorityClient.SubmitFailure = new InvalidOperationException("The remote procedure call failed. 0x800706BE");

        AcmeResponse finalized = await client.FinalizeAsync(order, csr, TestContext.Current.CancellationToken);
        AcmeResponse polled = await client.PostAsync(order.Location!, "", TestContext.Current.CancellationToken);

        Assert.Equal(HttpStatusCode.OK, finalized.StatusCode);
        Assert.Null(finalized.Header("Retry-After"));
        Assert.StartsWith("""{"status":"invalid",""", finalized.Body);
        Assert.Contains(
            "\"error\":{\"type\":\"urn:ietf:params:acme:error:serverInternal\",\"detail\":\"The ACME Server lost track of this Order's submission to the Certification Authority. Place a new Order.\"}",
            finalized.Body);
        Assert.StartsWith("""{"status":"invalid",""", polled.Body);
        Assert.Equal(OrderIdOf(order), harness.AuditSink.One(AuditEvents.SubmissionOrphaned).Field(AuditFieldNames.OrderId));
    }

    [Fact]
    public async Task An_unexpected_Pending_Request_fails_the_Order_and_is_left_at_the_CA()
    {
        // ADR 0068: a CA that pends a Servable template is misconfigured, and the ACME Server does
        // not clean up after it: the request stays where it sits.
        using AcmeServerHarness harness = Harness();
        using AcmeTestClient client = new(harness);
        (AcmeResponse order, byte[] csr) = await ReadyOrderAsync(harness, client, TestContext.Current.CancellationToken);
        harness.CertificationAuthorityClient.NextResult = CertificateSubmissionResult.Pending(4712, "Taken Under Submission", lastStatus: 0);

        AcmeResponse finalized = await client.FinalizeAsync(order, csr, TestContext.Current.CancellationToken);
        AcmeResponse polled = await client.PostAsync(order.Location!, "", TestContext.Current.CancellationToken);

        Assert.Equal(HttpStatusCode.InternalServerError, finalized.StatusCode);
        Assert.Equal(
            """{"type":"urn:ietf:params:acme:error:serverInternal","detail":"The Certification Authority held the request instead of issuing a certificate, which this ACME Server does not support. An administrator of this ACME Server can see the cause in its Readiness Report and Diagnostic Log. Place a new Order.","status":500}""",
            finalized.Body);
        Assert.StartsWith("""{"status":"invalid",""", polled.Body);
        Assert.Empty(harness.CertificationAuthorityClient.Revocations);
        LogCaptureEntry pending = Assert.Single(harness.Log.Entries, entry => entry.Message.Contains("for manager approval", StringComparison.Ordinal));
        Assert.Equal(LogLevel.Error, pending.Level);
        Assert.StartsWith(
            $"Certification Authority CONTOSO-ISSUING-CA held request 4712 for Order {OrderIdOf(order)} for manager approval",
            pending.Message,
            StringComparison.Ordinal);
        Assert.Contains("Taken Under Submission. It remains pending there.", pending.Message, StringComparison.Ordinal);
    }

    [Fact]
    public async Task A_submission_the_ACME_Server_lost_track_of_fails_the_Order_and_a_late_certificate_is_revoked()
    {
        // ADR 0061: a crash between writing the intent and recording the outcome leaves an Order
        // processing with nobody working on it. The sweep fails it and logs the intent for the
        // operator. Here the round trip merely outlives the timeout, which is the same thing from
        // the Order's side — and then the certificate arrives anyway, for an Order already failed.
        using AcmeServerHarness harness = Harness();
        using AcmeTestClient client = new(harness);
        (AcmeResponse order, byte[] csr) = await ReadyOrderAsync(harness, client, TestContext.Current.CancellationToken);
        BackgroundCycleReport? cycle = null;
        string? afterTheSweep = null;
        harness.CertificationAuthorityClient.WhileSubmitting = async _ =>
        {
            harness.Clock.Advance(TimeSpan.FromMinutes(5));
            cycle = await harness.RunAllCyclesAsync(TestContext.Current.CancellationToken);
            afterTheSweep = (await client.PostAsync(order.Location!, "", TestContext.Current.CancellationToken)).Body;
        };

        AcmeResponse finalized = await client.FinalizeAsync(order, csr, TestContext.Current.CancellationToken);

        const string error = "\"error\":{\"type\":\"urn:ietf:params:acme:error:serverInternal\",\"detail\":\"The ACME Server lost track of this Order's submission to the Certification Authority. Place a new Order.\"},\"profile\":\"AcmeWebServer\"}";
        Assert.True(cycle!.Succeeded);
        Assert.Contains(cycle.Outcomes, outcome => outcome.Name == "Orphaned submissions");
        Assert.StartsWith("""{"status":"invalid",""", afterTheSweep);
        Assert.EndsWith(error, afterTheSweep);
        Assert.Equal(HttpStatusCode.OK, finalized.StatusCode);
        Assert.Equal(afterTheSweep, finalized.Body);
        X509Certificate2 issued = Assert.Single(harness.CertificationAuthorityClient.Issued);
        Assert.Equal(
            [(ConfigurationString, issued.SerialNumber, RevocationReason.Unspecified)],
            harness.CertificationAuthorityClient.Revocations);
        // The intent, for the administrator who has to find the request at the CA.
        LogCaptureEntry orphaned = Assert.Single(harness.Log.Entries, entry => entry.Message.Contains("never completed", StringComparison.Ordinal));
        Assert.Equal(LogLevel.Error, orphaned.Level);
        Assert.Equal(
            $"Order {OrderIdOf(order)} was submitted to Certification Authority CONTOSO-ISSUING-CA at 03/01/2026 12:00:00 with CSR hash " +
            $"{Convert.ToHexStringLower(SHA256.HashData(csr))} and never completed. A request with that hash may exist at the " +
            "Certification Authority with no Issuance Record; it must be found and revoked by hand.",
            orphaned.Message);
        LogCaptureEntry late = Assert.Single(harness.Log.Entries, entry => entry.Message.Contains("after the Order had been failed as lost", StringComparison.Ordinal));
        Assert.Equal(LogLevel.Error, late.Level);
        Assert.StartsWith(
            $"Certification Authority CONTOSO-ISSUING-CA issued certificate {issued.SerialNumber} (request 4711) for Order {OrderIdOf(order)} after",
            late.Message,
            StringComparison.Ordinal);
    }

    [Fact]
    public async Task A_certificate_the_CA_returned_that_cannot_be_read_fails_the_Order()
    {
        using AcmeServerHarness harness = Harness();
        using AcmeTestClient client = new(harness);
        (AcmeResponse order, byte[] csr) = await ReadyOrderAsync(harness, client, TestContext.Current.CancellationToken);
        harness.CertificationAuthorityClient.NextResult = CertificateSubmissionResult.Issued(4712, [0x30, 0x00], []);

        AcmeResponse finalized = await client.FinalizeAsync(order, csr, TestContext.Current.CancellationToken);
        AcmeResponse polled = await client.PostAsync(order.Location!, "", TestContext.Current.CancellationToken);

        Assert.Equal(HttpStatusCode.InternalServerError, finalized.StatusCode);
        Assert.StartsWith(
            """{"type":"urn:ietf:params:acme:error:serverInternal","detail":"The certificate the Certification Authority returned could not be read. An administrator of this ACME Server can see the cause in its Readiness Report and Diagnostic Log. Place a new Order.","status":500}""",
            finalized.Body);
        Assert.StartsWith("""{"status":"invalid",""", polled.Body);

        // It exists at the CA, so the administrator has to be told where.
        LogCaptureEntry unreadable = Assert.Single(harness.Log.Entries, entry => entry.Message.Contains("could not be read", StringComparison.Ordinal));
        Assert.Equal(LogLevel.Error, unreadable.Level);
        Assert.Equal(
            $"The certificate Certification Authority CONTOSO-ISSUING-CA returned for request 4712 (Order {OrderIdOf(order)}) could not be read. It exists there and must be looked at by hand.",
            unreadable.Message);
        Assert.NotNull(unreadable.Exception);
    }

    [Fact]
    public async Task A_verdict_arriving_after_the_sweep_failed_the_Order_is_told_to_the_client_and_changes_nothing_stored()
    {
        using AcmeServerHarness harness = Harness();
        using AcmeTestClient client = new(harness);
        (AcmeResponse order, byte[] csr) = await ReadyOrderAsync(harness, client, TestContext.Current.CancellationToken);
        harness.CertificationAuthorityClient.NextResult = CertificateSubmissionResult.Denied(4712, "Denied by policy module.", lastStatus: 0);
        harness.CertificationAuthorityClient.WhileSubmitting = async _ =>
        {
            harness.Clock.Advance(TimeSpan.FromMinutes(5));
            await harness.RunAllCyclesAsync(TestContext.Current.CancellationToken);
        };

        AcmeResponse finalized = await client.FinalizeAsync(order, csr, TestContext.Current.CancellationToken);
        AcmeResponse polled = await client.PostAsync(order.Location!, "", TestContext.Current.CancellationToken);

        Assert.Equal(HttpStatusCode.Forbidden, finalized.StatusCode);
        Assert.StartsWith("""{"type":"https://docs.tamemycerts.com/acme-server/problems/certificationAuthorityDenied",""", finalized.Body);
        Assert.StartsWith("""{"status":"invalid",""", polled.Body);
        Assert.Contains("The ACME Server lost track of this Order's submission", polled.Body);
    }

    [Fact]
    public async Task A_submission_still_within_the_timeout_is_left_alone_by_the_sweep()
    {
        using AcmeServerHarness harness = Harness();
        using AcmeTestClient client = new(harness);
        (AcmeResponse order, byte[] csr) = await ReadyOrderAsync(harness, client, TestContext.Current.CancellationToken);
        harness.CertificationAuthorityClient.WhileSubmitting = async _ =>
        {
            harness.Clock.Advance(TimeSpan.FromMinutes(5) - TimeSpan.FromSeconds(1));
            await harness.RunAllCyclesAsync(TestContext.Current.CancellationToken);
        };

        AcmeResponse finalized = await client.FinalizeAsync(order, csr, TestContext.Current.CancellationToken);

        Assert.StartsWith("""{"status":"valid",""", finalized.Body);
        Assert.Empty(harness.CertificationAuthorityClient.Revocations);
    }

    [Fact]
    public async Task A_wildcard_and_an_IP_address_are_issued_and_verified_alongside_a_name()
    {
        using AcmeServerHarness harness = Harness();
        harness.DnsResolver.WithZone("example.test", "ns1.example.test", IPAddress.Parse("192.0.2.53"));
        using AcmeTestClient client = new(harness);
        await client.RegisterAsync(TestContext.Current.CancellationToken);
        AcmeResponse order = await client.MakeReadyAsync(
            harness,
            TestContext.Current.CancellationToken,
            ("dns", "*.example.test"),
            ("dns", DnsName),
            ("ip", "192.0.2.10"));
        using ECDsa key = CertificateSigningRequests.NewKey();
        byte[] csr = CertificateSigningRequests.WithCommonName(key, DnsName, "*.example.test", "192.0.2.10");

        AcmeResponse finalized = await client.FinalizeAsync(order, csr, TestContext.Current.CancellationToken);

        Assert.StartsWith(
            """{"status":"valid","expires":"2026-03-08T12:00:00Z","identifiers":[{"type":"dns","value":"*.example.test"},{"type":"dns","value":"www.example.test"},{"type":"ip","value":"192.0.2.10"}],""",
            finalized.Body);
        X509Certificate2 issued = Assert.Single(harness.CertificationAuthorityClient.Issued);
        X509SubjectAlternativeNameExtension names = issued.Extensions.OfType<X509SubjectAlternativeNameExtension>().Single();
        Assert.Equal(["www.example.test", "*.example.test"], names.EnumerateDnsNames());
        Assert.Equal([IPAddress.Parse("192.0.2.10")], names.EnumerateIPAddresses());
    }

    [Fact]
    public async Task The_certificate_resource_answers_a_plain_GET_and_refuses_another_Account()
    {
        using AcmeServerHarness harness = Harness();
        using AcmeTestClient client = new(harness);
        using AcmeTestClient other = new(harness);
        (AcmeResponse order, byte[] csr) = await ReadyOrderAsync(harness, client, TestContext.Current.CancellationToken);
        await other.RegisterAsync(TestContext.Current.CancellationToken);
        AcmeResponse finalized = await client.FinalizeAsync(order, csr, TestContext.Current.CancellationToken);
        string certificateUrl = RawJson.Text(finalized.Body, "certificate");

        AcmeResponse posted = await client.PostAsync(certificateUrl, "", TestContext.Current.CancellationToken);
        HttpResponseMessage got = await client.Http.GetAsync(certificateUrl, TestContext.Current.CancellationToken);
        AcmeResponse refused = await other.PostAsync(certificateUrl, "", TestContext.Current.CancellationToken);
        AcmeResponse badNonce = await client.PostAsync(
            certificateUrl,
            "",
            TestContext.Current.CancellationToken,
            request => request.Nonce = "00000000000000000000000000000000");

        Assert.Equal(posted.Body, await got.Content.ReadAsStringAsync(TestContext.Current.CancellationToken));
        Assert.Equal("application/pem-certificate-chain", got.Content.Headers.ContentType?.MediaType);
        Assert.Equal(HttpStatusCode.Forbidden, refused.StatusCode);
        Assert.Equal(
            """{"type":"urn:ietf:params:acme:error:unauthorized","detail":"This certificate belongs to another Account.","status":403}""",
            refused.Body);
        Assert.Contains("\"type\":\"urn:ietf:params:acme:error:badNonce\"", badNonce.Body);
    }

    [Fact]
    public async Task An_unknown_certificate_is_a_404_problem_document_by_POST_and_by_GET()
    {
        using AcmeServerHarness harness = Harness();
        using AcmeTestClient client = new(harness);
        await client.RegisterAsync(TestContext.Current.CancellationToken);
        string url = $"{AcmeServerHarness.BaseUrl}/acme/cert/00000000000000000000000000000000";

        AcmeResponse posted = await client.PostAsync(url, "", TestContext.Current.CancellationToken);
        HttpResponseMessage got = await client.Http.GetAsync(url, TestContext.Current.CancellationToken);

        Assert.Equal(HttpStatusCode.NotFound, posted.StatusCode);
        Assert.Equal(HttpStatusCode.NotFound, got.StatusCode);
        Assert.Equal(
            $$"""{"type":"https://docs.tamemycerts.com/acme-server/problems/resourceNotFound","detail":"There is no certificate at '{{url}}'.","status":404}""",
            posted.Body);
        Assert.Equal(posted.Body, await got.Content.ReadAsStringAsync(TestContext.Current.CancellationToken));
    }

    [Fact]
    public async Task Finalizing_when_the_only_Certificate_Template_can_no_longer_be_served_is_refused_and_the_Order_stays_ready()
    {
        // The deployment's change is told to the client as the deployment's (ADR 0055); the Order
        // is not failed, since nothing was submitted and the change may be undone.
        using AcmeServerHarness harness = Harness();
        using AcmeTestClient client = new(harness);
        (AcmeResponse order, byte[] csr) = await ReadyOrderAsync(harness, client, TestContext.Current.CancellationToken);
        harness.ActiveDirectory.Replace(new CertificateTemplateSpec("AcmeWebServer") { EnrollPermitted = false });
        harness.Clock.Advance(TimeSpan.FromMinutes(5));
        await harness.RunAllCyclesAsync(TestContext.Current.CancellationToken);

        AcmeResponse finalized = await client.FinalizeAsync(order, csr, TestContext.Current.CancellationToken);
        AcmeResponse polled = await client.PostAsync(order.Location!, "", TestContext.Current.CancellationToken);

        Assert.Equal(HttpStatusCode.ServiceUnavailable, finalized.StatusCode);
        Assert.StartsWith("""{"type":"https://docs.tamemycerts.com/acme-server/problems/noProfileOffered","detail":"This ACME Server offers no profile at the moment.""", finalized.Body);
        Assert.StartsWith("""{"status":"ready",""", polled.Body);
        Assert.Empty(harness.CertificationAuthorityClient.Submissions);
    }
}
