using System.Buffers.Text;
using System.Net;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using TameMyCerts.Acme.Domain.Issuance;
using TameMyCerts.Acme.Persistence;
using TameMyCerts.Acme.Server.Tests.Harness;

namespace TameMyCerts.Acme.Server.Tests.Endpoints;

/// <summary>
/// Renewal information (RFC 9773): the Renewal Window follows the schedule fixed at issuance from
/// the Certificate Template's overlap period (ADR 0012) until the Template Revision moves on, and
/// then opens at once (ADR 0012). The
/// Certification Authority is faked at the port; the faked one issues for a year from
/// 2026-03-01T12:00:00Z, which the clock also starts at.
/// </summary>
public sealed class RenewalInformationTests
{
    private const string DnsName = "www.example.test";
    private const string TemplateName = "AcmeWebServer";
    private const string RenewalInformationUrl = AcmeServerHarness.BaseUrl + "/acme/renewal-info/";
    private const string RevokeCertUrl = AcmeServerHarness.BaseUrl + "/acme/revoke-cert";

    private static AcmeServerHarness Harness(CertificateTemplateSpec? template = null) =>
        new AcmeServerHarness().WithCertificationAuthority("CONTOSO-ISSUING-CA", template ?? new CertificateTemplateSpec(TemplateName));

    /// <summary>Registers, orders and obtains one certificate; the key is of no further interest here.</summary>
    private static async Task<X509Certificate2> ObtainAsync(AcmeServerHarness harness, AcmeTestClient client, CancellationToken cancellationToken)
    {
        using ECDsa key = CertificateSigningRequests.NewKey();

        return await client.ObtainCertificateAsync(harness, key, cancellationToken, DnsName);
    }

    /// <summary>Lets discovery see an administrator's change: five minutes on, and one background cycle.</summary>
    private static async Task RefreshAsync(AcmeServerHarness harness, CancellationToken cancellationToken)
    {
        harness.Clock.Advance(TimeSpan.FromMinutes(5));
        await harness.RunAllCyclesAsync(cancellationToken);
    }

    [Fact]
    public async Task Advises_the_first_six_hours_of_the_overlap_period_while_the_Template_Revision_stands()
    {
        // Six weeks before a 2027-03-01T12:00:00Z expiry is 2027-01-18T12:00:00Z: when
        // autoenrollment would renew a certificate from this template.
        using AcmeServerHarness harness = Harness();
        using AcmeTestClient client = new(harness);
        X509Certificate2 certificate = await ObtainAsync(harness, client, TestContext.Current.CancellationToken);

        AcmeResponse advice = await client.GetAsync(RenewalInformationUrl + AcmeTestClient.CertificateIdOf(certificate), TestContext.Current.CancellationToken);

        Assert.Equal(HttpStatusCode.OK, advice.StatusCode);
        Assert.Equal("application/json", advice.ContentType);
        Assert.Equal(
            """{"suggestedWindow":{"start":"2027-01-18T12:00:00Z","end":"2027-01-18T18:00:00Z"}}""",
            advice.Body);
        Assert.Equal("21600", advice.Header("Retry-After"));
    }

    [Fact]
    public async Task Advises_a_certificate_the_Certification_Authority_truncated_below_the_Renewal_Period_halfway_through_its_life()
    {
        // The CA's own certificate has four weeks left, so it issues for four weeks whatever the
        // template asks. Six weeks before expiry would lie before issuance and tell every client
        // to renew on every run; half of 28 days is 14, which is 2026-03-15T12:00:00Z.
        using AcmeServerHarness harness = Harness();
        harness.CertificationAuthorityClient.Lifetime = TimeSpan.FromDays(28);
        using AcmeTestClient client = new(harness);
        X509Certificate2 certificate = await ObtainAsync(harness, client, TestContext.Current.CancellationToken);

        AcmeResponse advice = await client.GetAsync(RenewalInformationUrl + AcmeTestClient.CertificateIdOf(certificate), TestContext.Current.CancellationToken);

        Assert.Equal(HttpStatusCode.OK, advice.StatusCode);
        Assert.Equal(
            """{"suggestedWindow":{"start":"2026-03-15T12:00:00Z","end":"2026-03-15T18:00:00Z"}}""",
            advice.Body);
    }

    [Fact]
    public async Task Keeps_the_window_fixed_at_issuance_when_the_administrator_changes_the_Renewal_Period()
    {
        // The Renewal Period applies to the certificates issued after the change; holders of
        // earlier ones are moved by Reenroll All Certificate Holders. The certificate issued after
        // the change opens sixty days before its 2027-03-01T12:00:00Z expiry.
        using AcmeServerHarness harness = Harness();
        using AcmeTestClient client = new(harness);
        X509Certificate2 before = await ObtainAsync(harness, client, TestContext.Current.CancellationToken);
        harness.ActiveDirectory.Replace(new CertificateTemplateSpec(TemplateName) { OverlapPeriod = TimeSpan.FromDays(60) });
        await RefreshAsync(harness, TestContext.Current.CancellationToken);
        using AcmeTestClient later = new(harness);
        X509Certificate2 after = await ObtainAsync(harness, later, TestContext.Current.CancellationToken);

        AcmeResponse beforeAdvice = await client.GetAsync(RenewalInformationUrl + AcmeTestClient.CertificateIdOf(before), TestContext.Current.CancellationToken);
        AcmeResponse afterAdvice = await client.GetAsync(RenewalInformationUrl + AcmeTestClient.CertificateIdOf(after), TestContext.Current.CancellationToken);

        Assert.Equal(
            """{"suggestedWindow":{"start":"2027-01-18T12:00:00Z","end":"2027-01-18T18:00:00Z"}}""",
            beforeAdvice.Body);
        Assert.Equal(
            """{"suggestedWindow":{"start":"2026-12-31T12:00:00Z","end":"2026-12-31T18:00:00Z"}}""",
            afterAdvice.Body);
    }

    [Fact]
    public async Task Opens_the_window_at_once_when_the_administrator_increments_the_Template_Revision()
    {
        // "Reenroll All Certificate Holders" in the console increments the major version; discovery
        // picks it up on its next refresh, and every certificate from the old revision is advised
        // to renew within the next six hours — a random point each, so the fleet spreads.
        using AcmeServerHarness harness = Harness();
        using AcmeTestClient client = new(harness);
        X509Certificate2 certificate = await ObtainAsync(harness, client, TestContext.Current.CancellationToken);
        harness.ActiveDirectory.Replace(new CertificateTemplateSpec(TemplateName) { MajorRevision = 101 });
        harness.Clock.Advance(TimeSpan.FromDays(3));
        await harness.RunAllCyclesAsync(TestContext.Current.CancellationToken);

        AcmeResponse advice = await client.GetAsync(RenewalInformationUrl + AcmeTestClient.CertificateIdOf(certificate), TestContext.Current.CancellationToken);
        harness.Clock.Advance(TimeSpan.FromHours(2));
        AcmeResponse later = await client.GetAsync(RenewalInformationUrl + AcmeTestClient.CertificateIdOf(certificate), TestContext.Current.CancellationToken);

        Assert.Equal(HttpStatusCode.OK, advice.StatusCode);
        Assert.Equal(
            """{"suggestedWindow":{"start":"2026-03-04T12:00:00Z","end":"2026-03-04T18:00:00Z"}}""",
            advice.Body);

        // The same window two hours on: it opened when renewal was first advised, and stays there,
        // so that the random point a client picked in it is reached rather than pushed ahead.
        Assert.Equal(advice.Body, later.Body);
    }

    [Fact]
    public async Task A_Template_Revision_increment_that_leaves_the_certificate_s_key_refused_advises_nothing_and_warns_the_administrator()
    {
        // ADR 0012: the minimum key size raised in place from 2048 to 3072 bits, then "Reenroll All
        // Certificate Holders". A client renewing with its RSA 2048 key, as one that reuses its key
        // does, would be refused, so the holder keeps its schedule, and the Readiness Report names
        // the template and the keys it no longer accepts.
        using AcmeServerHarness harness = Harness(new CertificateTemplateSpec(TemplateName).ForRsa());
        using AcmeTestClient client = new(harness);
        using RSA key = CertificateSigningRequests.NewRsaKey();
        X509Certificate2 certificate = await client.ObtainCertificateAsync(harness, key, TestContext.Current.CancellationToken, DnsName);
        harness.ActiveDirectory.Replace(new CertificateTemplateSpec(TemplateName) { MajorRevision = 101 }.ForRsa() with { MinimumKeySize = 3072 });
        await RefreshAsync(harness, TestContext.Current.CancellationToken);
        await harness.RunBackgroundCycleAsync(TestContext.Current.CancellationToken);

        AcmeResponse advice = await client.GetAsync(RenewalInformationUrl + AcmeTestClient.CertificateIdOf(certificate), TestContext.Current.CancellationToken);
        AcmeResponse ready = await AcmeTestClient.ReadinessAsync(harness, TestContext.Current.CancellationToken);

        Assert.Equal(
            """{"suggestedWindow":{"start":"2027-01-18T12:00:00Z","end":"2027-01-18T18:00:00Z"}}""",
            advice.Body);
        Assert.Contains(
            "{\"warning\":\"TemplateNoLongerAcceptsIssuedKeys\",\"detail\":\"Certificate Template 'AcmeWebServer' no longer accepts " +
            "RSA keys of 2048 bits, and 1 unexpired certificate issued from it to 1 Account holds such a key.",
            ready.Body);
    }

    [Fact]
    public async Task Matches_a_serial_number_whose_DER_encoding_carries_a_leading_zero_octet()
    {
        // A serial with its high bit set is encoded with a leading 0x00 so that the INTEGER stays
        // positive. The identifier carries the content octets, zero included, and so does the
        // Issuance Record; a spelling without it would name nothing.
        using AcmeServerHarness harness = Harness();
        harness.CertificationAuthorityClient.SerialNumbersWithHighBit = true;
        using AcmeTestClient client = new(harness);
        X509Certificate2 certificate = await ObtainAsync(harness, client, TestContext.Current.CancellationToken);
        Assert.Equal(0x00, certificate.SerialNumberBytes.Span[0]);

        AcmeResponse advice = await client.GetAsync(RenewalInformationUrl + AcmeTestClient.CertificateIdOf(certificate), TestContext.Current.CancellationToken);

        Assert.Equal(HttpStatusCode.OK, advice.StatusCode);
    }

    [Fact]
    public async Task Keeps_advising_on_the_template_s_schedule_after_it_stops_being_Servable()
    {
        // Whether Enroll is still held decides whether new Orders are served, not whether the
        // certificates already issued are stale. Only the Template Revision says that.
        using AcmeServerHarness harness = Harness();
        using AcmeTestClient client = new(harness);
        X509Certificate2 certificate = await ObtainAsync(harness, client, TestContext.Current.CancellationToken);
        harness.ActiveDirectory.Replace(new CertificateTemplateSpec(TemplateName) { EnrollPermitted = false });
        await RefreshAsync(harness, TestContext.Current.CancellationToken);

        AcmeResponse advice = await client.GetAsync(RenewalInformationUrl + AcmeTestClient.CertificateIdOf(certificate), TestContext.Current.CancellationToken);

        Assert.Equal(HttpStatusCode.OK, advice.StatusCode);
        Assert.Equal(
            """{"suggestedWindow":{"start":"2027-01-18T12:00:00Z","end":"2027-01-18T18:00:00Z"}}""",
            advice.Body);
    }

    [Fact]
    public async Task Falls_back_to_the_overlap_period_recorded_at_issuance_when_the_template_is_gone_from_the_directory()
    {
        // A deleted template says nothing about the certificates issued from it. The Issuance
        // Record carries the schedule that was in force, and that is what is advised.
        using AcmeServerHarness harness = Harness(new CertificateTemplateSpec(TemplateName) { OverlapPeriod = TimeSpan.FromDays(14) });
        using AcmeTestClient client = new(harness);
        X509Certificate2 certificate = await ObtainAsync(harness, client, TestContext.Current.CancellationToken);
        harness.ActiveDirectory.Delete(TemplateName);
        await RefreshAsync(harness, TestContext.Current.CancellationToken);

        AcmeResponse advice = await client.GetAsync(RenewalInformationUrl + AcmeTestClient.CertificateIdOf(certificate), TestContext.Current.CancellationToken);

        Assert.Equal(HttpStatusCode.OK, advice.StatusCode);
        Assert.Equal(
            """{"suggestedWindow":{"start":"2027-02-15T12:00:00Z","end":"2027-02-15T18:00:00Z"}}""",
            advice.Body);
    }

    [Fact]
    public async Task Reports_a_window_in_the_past_for_a_revoked_certificate()
    {
        // RFC 9773 §4.3.2: a client whose random point in the window has passed renews at once,
        // which is what a revoked certificate calls for.
        using AcmeServerHarness harness = Harness();
        using AcmeTestClient client = new(harness);
        X509Certificate2 certificate = await ObtainAsync(harness, client, TestContext.Current.CancellationToken);
        harness.Clock.Advance(TimeSpan.FromDays(10));
        AcmeResponse revoked = await client.PostAsync(
            RevokeCertUrl,
            $$"""{"certificate":"{{Base64Url.EncodeToString(certificate.RawData)}}","reason":1}""",
            TestContext.Current.CancellationToken);
        Assert.Equal(HttpStatusCode.OK, revoked.StatusCode);

        AcmeResponse advice = await client.GetAsync(RenewalInformationUrl + AcmeTestClient.CertificateIdOf(certificate), TestContext.Current.CancellationToken);

        Assert.Equal(HttpStatusCode.OK, advice.StatusCode);
        Assert.Equal(
            """{"suggestedWindow":{"start":"2026-03-11T06:00:00Z","end":"2026-03-11T12:00:00Z"}}""",
            advice.Body);
    }

    [Fact]
    public async Task A_revoked_certificate_keeps_its_past_window_even_after_the_Template_Revision_moves_on()
    {
        // Revocation already says "replace at once"; there is no later moment to anchor a bump to,
        // and nothing is written to the record.
        using AcmeServerHarness harness = Harness();
        using AcmeTestClient client = new(harness);
        X509Certificate2 certificate = await ObtainAsync(harness, client, TestContext.Current.CancellationToken);
        AcmeResponse revoked = await client.PostAsync(
            RevokeCertUrl,
            $$"""{"certificate":"{{Base64Url.EncodeToString(certificate.RawData)}}","reason":1}""",
            TestContext.Current.CancellationToken);
        Assert.Equal(HttpStatusCode.OK, revoked.StatusCode);
        harness.ActiveDirectory.Replace(new CertificateTemplateSpec(TemplateName) { MajorRevision = 101 });
        harness.Clock.Advance(TimeSpan.FromDays(3));
        await harness.RunAllCyclesAsync(TestContext.Current.CancellationToken);

        AcmeResponse advice = await client.GetAsync(RenewalInformationUrl + AcmeTestClient.CertificateIdOf(certificate), TestContext.Current.CancellationToken);

        Assert.Equal(HttpStatusCode.OK, advice.StatusCode);
        Assert.Equal(
            """{"suggestedWindow":{"start":"2026-03-01T06:00:00Z","end":"2026-03-01T12:00:00Z"}}""",
            advice.Body);
        Assert.Null(await RenewalAdvisedAtAsync(harness, TestContext.Current.CancellationToken));
    }

    [Fact]
    public async Task Asking_about_a_current_certificate_does_not_anchor_the_window_a_later_Template_Revision_opens()
    {
        // Renewal is first advised when the Template Revision has moved on, not when a client first
        // asked: a client that polls from issuance onwards still gets a window that opens now.
        using AcmeServerHarness harness = Harness();
        using AcmeTestClient client = new(harness);
        X509Certificate2 certificate = await ObtainAsync(harness, client, TestContext.Current.CancellationToken);
        AcmeResponse current = await client.GetAsync(RenewalInformationUrl + AcmeTestClient.CertificateIdOf(certificate), TestContext.Current.CancellationToken);
        harness.ActiveDirectory.Replace(new CertificateTemplateSpec(TemplateName) { MajorRevision = 101 });
        harness.Clock.Advance(TimeSpan.FromDays(3));
        await harness.RunAllCyclesAsync(TestContext.Current.CancellationToken);

        AcmeResponse advice = await client.GetAsync(RenewalInformationUrl + AcmeTestClient.CertificateIdOf(certificate), TestContext.Current.CancellationToken);

        Assert.Equal(
            """{"suggestedWindow":{"start":"2027-01-18T12:00:00Z","end":"2027-01-18T18:00:00Z"}}""",
            current.Body);
        Assert.Equal(
            """{"suggestedWindow":{"start":"2026-03-04T12:00:00Z","end":"2026-03-04T18:00:00Z"}}""",
            advice.Body);
    }

    /// <summary>When renewal of the one certificate issued was first advised, as its Issuance Record keeps it.</summary>
    private static async Task<DateTime?> RenewalAdvisedAtAsync(AcmeServerHarness harness, CancellationToken cancellationToken)
    {
        await using AsyncServiceScope scope = harness.Services.CreateAsyncScope();
        IssuanceRecord record = await scope.ServiceProvider.GetRequiredService<AcmeDbContext>().IssuanceRecords.SingleAsync(cancellationToken);

        return record.RenewalAdvisedAtUtc;
    }

    [Fact]
    public async Task Answers_404_as_a_problem_document_for_a_certificate_this_ACME_Server_did_not_issue()
    {
        // Same issuer, real serial number, no Issuance Record: a certificate an administrator
        // enrolled at the Certification Authority directly. There is no advice to give, and the
        // answer is the protocol's, not an error page.
        using AcmeServerHarness harness = Harness();
        using AcmeTestClient client = new(harness);
        using ECDsa key = CertificateSigningRequests.NewKey();
        X509Certificate2 stranger = harness.CertificationAuthorityClient.IssueBesideAcme(CertificateSigningRequests.WithoutSubject(key, DnsName));

        AcmeResponse advice = await client.GetAsync(RenewalInformationUrl + AcmeTestClient.CertificateIdOf(stranger), TestContext.Current.CancellationToken);

        Assert.Equal(HttpStatusCode.NotFound, advice.StatusCode);
        Assert.Equal("application/problem+json", advice.ContentType);
        Assert.Equal(
            """{"type":"urn:ietf:params:acme:error:malformed","detail":"This ACME Server did not issue a certificate with that issuer key identifier and serial number, so it holds no renewal information for it.","status":404}""",
            advice.Body);
        Assert.Null(advice.Header("Retry-After"));
    }

    [Theory]
    [InlineData("aYhba4dGQEHhs3uEe6CuLN4ByNQ")]
    [InlineData("aYhba4dGQEHhs3uEe6CuLN4ByNQ.AIdlQyE.extra")]
    [InlineData(".AIdlQyE")]
    [InlineData("aYhba4dGQEHhs3uEe6CuLN4ByNQ.")]
    [InlineData("aYhba4dGQEHhs3uEe6CuLN4ByNQ.not+base64url!")]
    [InlineData("aYhba4dGQEHhs3uEe6CuLN4ByNQ.AIdlQyE=")]
    [InlineData("aYhba4dGQEHhs3uEe6CuLN4ByNQ.AIdl%20QyE")]
    [InlineData("%20aYhba4dGQEHhs3uEe6CuLN4ByNQ.AIdlQyE")]
    [InlineData("aYhba4dGQEHhs3uEe6CuLN4ByNQ.AIdlQyE%0A")]
    [InlineData("aYhba4dGQEHhs3uEe6CuLN4ByNQ.AIdl%09QyE")]
    public async Task Refuses_a_certificate_identifier_that_is_not_two_unpadded_base64url_parts_joined_by_a_dot(string certificateId)
    {
        using AcmeServerHarness harness = Harness();
        using AcmeTestClient client = new(harness);

        AcmeResponse advice = await client.GetAsync(RenewalInformationUrl + certificateId, TestContext.Current.CancellationToken);

        Assert.Equal(HttpStatusCode.BadRequest, advice.StatusCode);
        Assert.Equal("application/problem+json", advice.ContentType);
        Assert.Contains("\"type\":\"urn:ietf:params:acme:error:malformed\"", advice.Body);
        Assert.Contains("RFC 9773", advice.Body);
    }

    [Fact]
    public async Task A_malformed_certificate_identifier_is_told_what_RFC_9773_wants_instead()
    {
        using AcmeServerHarness harness = Harness();
        using AcmeTestClient client = new(harness);

        AcmeResponse advice = await client.GetAsync(RenewalInformationUrl + "aYhba4dGQEHhs3uEe6CuLN4ByNQ", TestContext.Current.CancellationToken);

        Assert.Equal(
            """{"type":"urn:ietf:params:acme:error:malformed","detail":"'aYhba4dGQEHhs3uEe6CuLN4ByNQ' is not a certificate identifier. RFC 9773 §4.1 wants the base64url of the certificate's authority key identifier, a dot, and the base64url of its serial number, without padding.","status":400}""",
            advice.Body);
    }

    [Fact]
    public async Task Answers_a_well_formed_identifier_of_a_certificate_nobody_issued_with_404_rather_than_400()
    {
        // The example identifier from RFC 9773 §4.1 itself: well formed, and unknown here.
        using AcmeServerHarness harness = Harness();
        using AcmeTestClient client = new(harness);

        AcmeResponse advice = await client.GetAsync(RenewalInformationUrl + "aYhba4dGQEHhs3uEe6CuLN4ByNQ.AIdlQyE", TestContext.Current.CancellationToken);

        Assert.Equal(HttpStatusCode.NotFound, advice.StatusCode);
    }

    [Fact]
    public async Task Opens_the_window_at_once_when_a_Servable_successor_supersedes_the_template()
    {
        // ADR 0062: the administrator publishes a successor naming this template on its Superseded
        // Templates tab. The revision has not moved, and the old template is still Servable; the
        // certificates from it are advised exactly as after a revision bump.
        using AcmeServerHarness harness = Harness();
        using AcmeTestClient client = new(harness);
        X509Certificate2 certificate = await ObtainAsync(harness, client, TestContext.Current.CancellationToken);
        harness.ActiveDirectory.Publish("CONTOSO-ISSUING-CA", new CertificateTemplateSpec("AcmeWebServer2") { SupersededTemplates = [TemplateName] });
        harness.Clock.Advance(TimeSpan.FromDays(3));
        await harness.RunAllCyclesAsync(TestContext.Current.CancellationToken);

        AcmeResponse advice = await client.GetAsync(RenewalInformationUrl + AcmeTestClient.CertificateIdOf(certificate), TestContext.Current.CancellationToken);
        harness.Clock.Advance(TimeSpan.FromHours(2));
        AcmeResponse later = await client.GetAsync(RenewalInformationUrl + AcmeTestClient.CertificateIdOf(certificate), TestContext.Current.CancellationToken);

        Assert.Equal(
            """{"suggestedWindow":{"start":"2026-03-04T12:00:00Z","end":"2026-03-04T18:00:00Z"}}""",
            advice.Body);
        Assert.Equal(advice.Body, later.Body);
    }

    [Fact]
    public async Task A_successor_that_is_not_Servable_leaves_the_template_s_schedule_alone()
    {
        // A successor prepared but not yet enrollable would send the fleet into refusals.
        using AcmeServerHarness harness = Harness();
        using AcmeTestClient client = new(harness);
        X509Certificate2 certificate = await ObtainAsync(harness, client, TestContext.Current.CancellationToken);
        harness.ActiveDirectory.Publish(
            "CONTOSO-ISSUING-CA",
            new CertificateTemplateSpec("AcmeWebServer2") { SupersededTemplates = [TemplateName], EnrollPermitted = false });
        await RefreshAsync(harness, TestContext.Current.CancellationToken);

        AcmeResponse advice = await client.GetAsync(RenewalInformationUrl + AcmeTestClient.CertificateIdOf(certificate), TestContext.Current.CancellationToken);

        Assert.Equal(
            """{"suggestedWindow":{"start":"2027-01-18T12:00:00Z","end":"2027-01-18T18:00:00Z"}}""",
            advice.Body);
    }

    [Fact]
    public async Task A_successor_that_cannot_accept_the_certificate_s_key_leaves_the_template_s_schedule_alone()
    {
        // ADR 0062: an RSA client renewing would be issued from the RSA template again, so
        // advising it would only start a renewal loop.
        using AcmeServerHarness harness = Harness(new CertificateTemplateSpec(TemplateName).ForRsa());
        using AcmeTestClient client = new(harness);
        using RSA key = CertificateSigningRequests.NewRsaKey();
        X509Certificate2 certificate = await client.ObtainCertificateAsync(harness, key, TestContext.Current.CancellationToken, DnsName);
        harness.ActiveDirectory.Publish("CONTOSO-ISSUING-CA", new CertificateTemplateSpec("AcmeWebServer2") { SupersededTemplates = [TemplateName] });
        await RefreshAsync(harness, TestContext.Current.CancellationToken);

        AcmeResponse advice = await client.GetAsync(RenewalInformationUrl + AcmeTestClient.CertificateIdOf(certificate), TestContext.Current.CancellationToken);

        Assert.Equal(
            """{"suggestedWindow":{"start":"2027-01-18T12:00:00Z","end":"2027-01-18T18:00:00Z"}}""",
            advice.Body);
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task A_successor_whose_usage_set_the_request_is_not_served_by_leaves_the_template_s_schedule_alone(bool otherDefaultSetPublished)
    {
        // ADR 0062: the successor adds IP security IKE intermediate, so a renewal for Server
        // Authentication stays on the Superseded Template. With a template offering Server and
        // Client Authentication beside it, the renewal is not diverted there either.
        using AcmeServerHarness harness = Harness();
        using AcmeTestClient client = new(harness);
        X509Certificate2 certificate = await ObtainAsync(harness, client, TestContext.Current.CancellationToken);
        harness.ActiveDirectory.Publish(
            "CONTOSO-ISSUING-CA",
            new CertificateTemplateSpec("AcmeWebServer2")
            {
                SupersededTemplates = [TemplateName],
                ExtendedKeyUsages = ["1.3.6.1.5.5.7.3.1", "1.3.6.1.5.5.8.2.2"],
            });

        if (otherDefaultSetPublished)
        {
            harness.ActiveDirectory.Publish(
                "CONTOSO-ISSUING-CA",
                new CertificateTemplateSpec("AcmeClientServer") { ExtendedKeyUsages = ["1.3.6.1.5.5.7.3.1", "1.3.6.1.5.5.7.3.2"] });
        }

        await RefreshAsync(harness, TestContext.Current.CancellationToken);

        AcmeResponse advice = await client.GetAsync(RenewalInformationUrl + AcmeTestClient.CertificateIdOf(certificate), TestContext.Current.CancellationToken);

        Assert.Equal(
            """{"suggestedWindow":{"start":"2027-01-18T12:00:00Z","end":"2027-01-18T18:00:00Z"}}""",
            advice.Body);
    }

    [Fact]
    public async Task A_certificate_issued_under_a_named_Profile_is_not_advised_through_supersession()
    {
        // A renewal naming the Superseded Template is issued from it again; only reconfiguring the
        // client moves it.
        using AcmeServerHarness harness = Harness();
        using AcmeTestClient client = new(harness);
        X509Certificate2 certificate = await ObtainUnderProfileAsync(harness, client, TestContext.Current.CancellationToken);
        harness.ActiveDirectory.Publish("CONTOSO-ISSUING-CA", new CertificateTemplateSpec("AcmeWebServer2") { SupersededTemplates = [TemplateName] });
        await RefreshAsync(harness, TestContext.Current.CancellationToken);

        AcmeResponse advice = await client.GetAsync(RenewalInformationUrl + AcmeTestClient.CertificateIdOf(certificate), TestContext.Current.CancellationToken);

        Assert.Equal(
            """{"suggestedWindow":{"start":"2027-01-18T12:00:00Z","end":"2027-01-18T18:00:00Z"}}""",
            advice.Body);
    }

    [Fact]
    public async Task A_certificate_issued_under_a_named_Profile_is_still_advised_when_the_Template_Revision_moves_on()
    {
        // The Template Revision rule is unchanged: a renewal under the same Profile is issued from
        // the new revision.
        using AcmeServerHarness harness = Harness();
        using AcmeTestClient client = new(harness);
        X509Certificate2 certificate = await ObtainUnderProfileAsync(harness, client, TestContext.Current.CancellationToken);
        harness.ActiveDirectory.Publish("CONTOSO-ISSUING-CA", new CertificateTemplateSpec("AcmeWebServer2") { SupersededTemplates = [TemplateName] });
        harness.ActiveDirectory.Replace(new CertificateTemplateSpec(TemplateName) { MajorRevision = 101 });
        harness.Clock.Advance(TimeSpan.FromDays(3));
        await harness.RunAllCyclesAsync(TestContext.Current.CancellationToken);

        AcmeResponse advice = await client.GetAsync(RenewalInformationUrl + AcmeTestClient.CertificateIdOf(certificate), TestContext.Current.CancellationToken);

        Assert.Equal(
            """{"suggestedWindow":{"start":"2026-03-04T12:00:00Z","end":"2026-03-04T18:00:00Z"}}""",
            advice.Body);
    }

    /// <summary>Registers, orders under the Profile <see cref="TemplateName"/> and obtains one certificate.</summary>
    private static async Task<X509Certificate2> ObtainUnderProfileAsync(AcmeServerHarness harness, AcmeTestClient client, CancellationToken cancellationToken)
    {
        using ECDsa key = CertificateSigningRequests.NewKey();
        await client.RegisterAsync(cancellationToken);
        AcmeResponse order = await client.MakeReadyWithProfileAsync(harness, TemplateName, cancellationToken, ("dns", DnsName));
        AcmeResponse finalized = await client.FinalizeAsync(order, CertificateSigningRequests.WithoutSubject(key, DnsName), cancellationToken);
        Assert.Equal(HttpStatusCode.OK, finalized.StatusCode);

        return harness.CertificationAuthorityClient.Issued[^1];
    }
}
