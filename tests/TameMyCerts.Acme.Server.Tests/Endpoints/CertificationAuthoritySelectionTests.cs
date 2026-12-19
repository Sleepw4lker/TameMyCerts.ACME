using System.Net;
using System.Security.Cryptography;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using TameMyCerts.Acme.Domain.Auditing;
using TameMyCerts.Acme.Domain.Issuance;
using TameMyCerts.Acme.Domain.Orders;
using TameMyCerts.Acme.Persistence.Stores;
using TameMyCerts.Acme.Server.Tests.Fakes;
using TameMyCerts.Acme.Server.Tests.Harness;

namespace TameMyCerts.Acme.Server.Tests.Endpoints;

/// <summary>
/// Which Certification Authority a submission goes to when several publish the Certificate
/// Template: one the probe can reach, another when that one cannot be reached, and a failure only
/// when none answers (ADR 0061). A Certification Authority that answers settles the Order whatever
/// it says.
/// </summary>
public sealed class CertificationAuthoritySelectionTests
{
    private const string DnsName = "www.example.test";
    private const string TemplateName = "AcmeWebServer";
    private const string Contoso = "CONTOSO-ISSUING-CA";
    private const string Fabrikam = "FABRIKAM-ISSUING-CA";

    private static readonly string s_contoso = AcmeServerHarness.ConfigurationStringOf(Contoso);
    private static readonly string s_fabrikam = AcmeServerHarness.ConfigurationStringOf(Fabrikam);

    private static AcmeServerHarness Harness() =>
        new AcmeServerHarness()
            .WithCertificationAuthority(Contoso, new CertificateTemplateSpec(TemplateName))
            .WithCertificationAuthority(Fabrikam, new CertificateTemplateSpec(TemplateName))
            // Some of these tests issue for one name more often than the duplicate certificate limit
            // allows, to see which Certification Authority is asked.
            .WithSetting("Acme:RateLimiting:DuplicateCertificate:Count", "0");

    private static async Task<AcmeResponse> IssueAsync(AcmeServerHarness harness, AcmeTestClient client, CancellationToken cancellationToken)
    {
        AcmeResponse order = await client.MakeReadyAsync(harness, cancellationToken, ("dns", DnsName));
        using ECDsa key = CertificateSigningRequests.NewKey();

        return await client.FinalizeAsync(order, CertificateSigningRequests.WithoutSubject(key, DnsName), cancellationToken);
    }

    [Fact]
    public async Task A_submission_goes_to_one_of_the_Certification_Authorities_publishing_the_template()
    {
        using AcmeServerHarness harness = Harness();
        using AcmeTestClient client = new(harness);
        await client.RegisterAsync(TestContext.Current.CancellationToken);

        AcmeResponse finalized = await IssueAsync(harness, client, TestContext.Current.CancellationToken);

        Assert.Equal(HttpStatusCode.OK, finalized.StatusCode);
        CertificateSubmission submission = Assert.Single(harness.CertificationAuthorityClient.Submissions);
        Assert.Contains(submission.ConfigurationString, (string[])[s_contoso, s_fabrikam]);
    }

    [Fact]
    public async Task A_Certification_Authority_the_probe_could_not_reach_is_passed_over()
    {
        using AcmeServerHarness harness = Harness();
        harness.CertificationAuthorityClient.ProbeFailures[s_contoso] = new InvalidOperationException("The RPC server is unavailable.");
        await harness.RunAllCyclesAsync(TestContext.Current.CancellationToken);
        using AcmeTestClient client = new(harness);
        await client.RegisterAsync(TestContext.Current.CancellationToken);

        for (int attempt = 0; attempt < 5; attempt++)
        {
            Assert.Equal(HttpStatusCode.OK, (await IssueAsync(harness, client, TestContext.Current.CancellationToken)).StatusCode);
        }

        Assert.All(harness.CertificationAuthorityClient.Submissions, submission => Assert.Equal(s_fabrikam, submission.ConfigurationString));
    }

    [Fact]
    public async Task A_submission_that_cannot_reach_its_Certification_Authority_goes_on_to_the_next_and_the_Order_records_where_it_went()
    {
        using AcmeServerHarness harness = Harness();
        harness.CertificationAuthorityClient.SubmitFailures[s_contoso] = new CertificationAuthorityUnreachableException("The RPC server is unavailable.");
        using AcmeTestClient client = new(harness);
        await client.RegisterAsync(TestContext.Current.CancellationToken);

        AcmeResponse finalized = await IssueAsync(harness, client, TestContext.Current.CancellationToken);

        Assert.Equal(HttpStatusCode.OK, finalized.StatusCode);
        Assert.Equal(s_fabrikam, Assert.Single(harness.CertificationAuthorityClient.Submissions).ConfigurationString);
        await using AsyncServiceScope scope = harness.Services.CreateAsyncScope();
        string certificateUrl = RawJson.Text(finalized.Body, "certificate");
        IssuanceRecord? record = await scope.ServiceProvider
            .GetRequiredService<IssuanceRecordStore>()
            .FindByIdAsync(certificateUrl[(certificateUrl.LastIndexOf('/') + 1)..], TestContext.Current.CancellationToken);
        Assert.Equal(Fabrikam, record!.CertificationAuthorityName);
        Assert.Equal(Fabrikam, harness.AuditSink.One(AuditEvents.CertificateIssued).Field(AuditFieldNames.CertificationAuthority));
    }

    [Fact]
    public async Task A_submission_lost_at_the_next_Certification_Authority_tried_is_reported_against_that_one()
    {
        // The intent is written again for each Certification Authority tried, so that a request the
        // ACME Server loses track of is looked for where it may exist, not at the first one tried.
        // Which one is tried first is random, so the first submission fails whichever it reaches.
        using AcmeServerHarness harness = Harness();
        using AcmeTestClient client = new(harness);
        await client.RegisterAsync(TestContext.Current.CancellationToken);
        int submissions = 0;
        harness.CertificationAuthorityClient.WhileSubmitting = async _ =>
        {
            if (++submissions == 1)
            {
                throw new CertificationAuthorityUnreachableException("The RPC server is unavailable.");
            }

            harness.Clock.Advance(TimeSpan.FromMinutes(5));
            await harness.RunAllCyclesAsync(TestContext.Current.CancellationToken);
        };

        await IssueAsync(harness, client, TestContext.Current.CancellationToken);

        Assert.Equal(2, harness.CertificationAuthorityClient.Submissions.Count);
        string second = harness.CertificationAuthorityClient.Submissions[1].ConfigurationString == s_contoso ? Contoso : Fabrikam;
        Assert.Equal(second, harness.AuditSink.One(AuditEvents.SubmissionOrphaned).Field(AuditFieldNames.CertificationAuthority));
    }

    [Fact]
    public async Task A_submission_failure_teaches_readiness_what_the_next_probe_would_have()
    {
        // One Certification Authority, so that the submission is sure to reach it. Which one of
        // several is tried first is random, so the skipping of a known-unreachable one is proved on
        // the choice itself, in CertificationAuthorityChoiceTests.
        using AcmeServerHarness harness = new AcmeServerHarness().WithCertificationAuthority(Contoso, new CertificateTemplateSpec(TemplateName));
        harness.CertificationAuthorityClient.SubmitFailures[s_contoso] = new CertificationAuthorityUnreachableException("The RPC server is unavailable.");
        using AcmeTestClient client = new(harness);
        await client.RegisterAsync(TestContext.Current.CancellationToken);

        AcmeResponse failed = await IssueAsync(harness, client, TestContext.Current.CancellationToken);
        AcmeResponse ready = await AcmeTestClient.ReadinessAsync(harness, TestContext.Current.CancellationToken);

        Assert.Equal(HttpStatusCode.ServiceUnavailable, failed.StatusCode);
        Assert.Contains(
            """{"name":"CONTOSO-ISSUING-CA","status":"degraded","probedAt":"2026-03-01T12:00:00Z","detail":"The Certification Authority could not be reached: The RPC server is unavailable."}""",
            ready.Body);
    }

    [Fact]
    public async Task A_Certification_Authority_passed_over_is_tried_again_once_a_probe_reaches_it()
    {
        // The probe interval is the cooldown: nothing else brings it back, and nothing else is needed.
        using AcmeServerHarness harness = Harness();
        harness.CertificationAuthorityClient.SubmitFailures[s_contoso] = new CertificationAuthorityUnreachableException("The RPC server is unavailable.");
        harness.CertificationAuthorityClient.SubmitFailures[s_fabrikam] = new CertificationAuthorityUnreachableException("The RPC server is unavailable.");
        using AcmeTestClient client = new(harness);
        await client.RegisterAsync(TestContext.Current.CancellationToken);
        await IssueAsync(harness, client, TestContext.Current.CancellationToken);
        harness.CertificationAuthorityClient.SubmitFailures.Clear();
        harness.Clock.Advance(TimeSpan.FromMinutes(1));
        await harness.RunAllCyclesAsync(TestContext.Current.CancellationToken);

        AcmeResponse ready = await AcmeTestClient.ReadinessAsync(harness, TestContext.Current.CancellationToken);
        AcmeResponse later = await IssueAsync(harness, client, TestContext.Current.CancellationToken);

        Assert.DoesNotContain("\"status\":\"degraded\"", ready.Body);
        Assert.Equal(HttpStatusCode.OK, later.StatusCode);
    }

    [Fact]
    public async Task Known_unreachable_Certification_Authorities_are_still_tried_when_none_is_known_reachable()
    {
        // The probe may be stale; an Order is not refused on it.
        using AcmeServerHarness harness = Harness();
        harness.CertificationAuthorityClient.ProbeFailure = new InvalidOperationException("The RPC server is unavailable.");
        await harness.RunAllCyclesAsync(TestContext.Current.CancellationToken);
        using AcmeTestClient client = new(harness);
        await client.RegisterAsync(TestContext.Current.CancellationToken);

        AcmeResponse finalized = await IssueAsync(harness, client, TestContext.Current.CancellationToken);

        Assert.Equal(HttpStatusCode.OK, finalized.StatusCode);
        Assert.Single(harness.CertificationAuthorityClient.Submissions);
    }

    [Fact]
    public async Task When_no_Certification_Authority_can_be_reached_the_Order_stays_ready_and_the_client_is_told_to_try_again()
    {
        // Nothing reached any Certification Authority, so no duplicate issuance is possible and the
        // same finalize may be sent again (ADR 0061).
        using AcmeServerHarness harness = Harness();
        harness.CertificationAuthorityClient.SubmitFailures[s_contoso] = new CertificationAuthorityUnreachableException("Contoso is down.");
        harness.CertificationAuthorityClient.SubmitFailures[s_fabrikam] = new CertificationAuthorityUnreachableException("Fabrikam is down.");
        using AcmeTestClient client = new(harness);
        await client.RegisterAsync(TestContext.Current.CancellationToken);

        AcmeResponse unavailable = await IssueAsync(harness, client, TestContext.Current.CancellationToken);

        Assert.Equal(HttpStatusCode.ServiceUnavailable, unavailable.StatusCode);
        Assert.Equal("60", unavailable.Header("Retry-After"));
        Assert.Contains("\"type\":\"urn:ietf:params:acme:error:serverInternal\"", unavailable.Body);
        Assert.Contains("\"status\":503", unavailable.Body);
        Assert.Contains("No Certification Authority could be reached. An administrator of this ACME Server can see the cause in its Readiness Report and Diagnostic Log.", unavailable.Body);
        Assert.DoesNotContain("CONTOSO", unavailable.Body);
        Assert.DoesNotContain("FABRIKAM", unavailable.Body);
        Assert.DoesNotContain("is down", unavailable.Body);
        Assert.Contains("Retry after 60 seconds.", unavailable.Body);
        Assert.Empty(harness.CertificationAuthorityClient.Submissions);
    }

    [Fact]
    public async Task When_a_failure_is_not_known_to_have_never_arrived_the_Order_fails_naming_each_failure()
    {
        // Only a transport failure counts as never arrived; Contoso's address cannot even be looked
        // up, so the Order is not left ready, and it fails as it does for an answer (ADR 0061).
        using AcmeServerHarness harness = Harness();
        harness.CertificationAuthorityClient.ConfigurationStrings.Remove(Contoso);
        harness.CertificationAuthorityClient.SubmitFailures[s_fabrikam] = new CertificationAuthorityUnreachableException("Fabrikam is down.");
        using AcmeTestClient client = new(harness);
        await client.RegisterAsync(TestContext.Current.CancellationToken);

        AcmeResponse failed = await IssueAsync(harness, client, TestContext.Current.CancellationToken);

        Assert.Equal(HttpStatusCode.InternalServerError, failed.StatusCode);
        Assert.Null(failed.Header("Retry-After"));
        Assert.Contains("\"type\":\"urn:ietf:params:acme:error:serverInternal\"", failed.Body);
        Assert.Contains("No Certification Authority took the request. An administrator of this ACME Server can see the cause in its Readiness Report and Diagnostic Log.", failed.Body);
        Assert.DoesNotContain("CONTOSO", failed.Body);
        Assert.DoesNotContain("FABRIKAM", failed.Body);
        Assert.DoesNotContain("is down", failed.Body);
        Assert.Contains(" Place a new Order.", failed.Body);
        Assert.Empty(harness.CertificationAuthorityClient.Submissions);
    }

    [Fact]
    public async Task A_submission_that_may_have_reached_its_Certification_Authority_fails_the_Order_as_orphaned_and_goes_to_no_other()
    {
        // RPC_S_CALL_FAILED: the call broke after the CA may have received it. The same request
        // sent to the next Certification Authority could be issued twice, so the Order fails and
        // keeps naming the one that may hold it, and the administrator is told where to look for
        // it (ADR 0061). Which one is tried first is random, so the first submission fails
        // whichever it reaches, and the other would issue. A probe round has reached both first,
        // so that marking the one that failed unreachable would be announced.
        using AcmeServerHarness harness = Harness();
        await harness.RunAllCyclesAsync(TestContext.Current.CancellationToken);
        using AcmeTestClient client = new(harness);
        await client.RegisterAsync(TestContext.Current.CancellationToken);
        harness.CertificationAuthorityClient.WhileSubmitting = _ =>
            harness.CertificationAuthorityClient.Submissions.Count == 1
                ? throw new InvalidOperationException("The remote procedure call failed. 0x800706BE")
                : Task.CompletedTask;
        AcmeResponse order = await client.MakeReadyAsync(harness, TestContext.Current.CancellationToken, ("dns", DnsName));
        using ECDsa key = CertificateSigningRequests.NewKey();
        byte[] csr = CertificateSigningRequests.WithoutSubject(key, DnsName);

        AcmeResponse failed = await client.FinalizeAsync(order, csr, TestContext.Current.CancellationToken);

        Assert.Equal(HttpStatusCode.OK, failed.StatusCode);
        Assert.StartsWith("""{"status":"invalid",""", failed.Body);
        Assert.Contains(
            "\"error\":{\"type\":\"urn:ietf:params:acme:error:serverInternal\",\"detail\":\"The ACME Server lost track of this Order's submission to the Certification Authority. Place a new Order.\"}",
            failed.Body);
        CertificateSubmission first = Assert.Single(harness.CertificationAuthorityClient.Submissions);
        string firstName = first.ConfigurationString == s_contoso ? Contoso : Fabrikam;
        Assert.Empty(harness.CertificationAuthorityClient.Issued);
        await using AsyncServiceScope scope = harness.Services.CreateAsyncScope();
        Order? stored = await scope.ServiceProvider
            .GetRequiredService<OrderStore>()
            .FindByIdAsync(order.Location![(order.Location!.LastIndexOf('/') + 1)..], TestContext.Current.CancellationToken);
        Assert.Equal(OrderStatus.Invalid, stored!.Status);
        Assert.Equal(firstName, stored.CertificationAuthorityName);
        AuditEvent orphaned = harness.AuditSink.One(AuditEvents.SubmissionOrphaned);
        Assert.Equal(firstName, orphaned.Field(AuditFieldNames.CertificationAuthority));
        Assert.Equal(Convert.ToHexStringLower(SHA256.HashData(csr)), orphaned.Field(AuditFieldNames.CsrHash));
        Assert.Empty(harness.AuditSink.Of(AuditEvents.CertificationAuthorityUnreachable));
        LogCaptureEntry logged = Assert.Single(
            harness.Log.Entries,
            entry => entry.Message.Contains("failed in a way that may have left the request there", StringComparison.Ordinal));
        Assert.Equal(LogLevel.Error, logged.Level);
        Assert.Contains($"to Certification Authority {firstName} failed", logged.Message, StringComparison.Ordinal);
        Assert.Contains($"CSR hash {Convert.ToHexStringLower(SHA256.HashData(csr))}.", logged.Message, StringComparison.Ordinal);
        Assert.Contains("The remote procedure call failed. 0x800706BE", logged.Exception, StringComparison.Ordinal);
    }

    [Fact]
    public async Task A_Certification_Authority_whose_address_cannot_be_looked_up_is_passed_over_for_the_next()
    {
        // Nothing is sent to a Certification Authority whose configuration string is not known, so
        // nothing can be issued twice and the next one publishing the template is tried. Fabrikam's
        // probe fails, so that it is tried last and Contoso's lookup fails first.
        using AcmeServerHarness harness = Harness();
        harness.CertificationAuthorityClient.ProbeFailures[s_fabrikam] = new InvalidOperationException("The RPC server is unavailable.");
        await harness.RunAllCyclesAsync(TestContext.Current.CancellationToken);
        harness.CertificationAuthorityClient.ConfigurationStrings.Remove(Contoso);
        using AcmeTestClient client = new(harness);
        await client.RegisterAsync(TestContext.Current.CancellationToken);

        AcmeResponse finalized = await IssueAsync(harness, client, TestContext.Current.CancellationToken);

        Assert.Equal(HttpStatusCode.OK, finalized.StatusCode);
        Assert.Equal(s_fabrikam, Assert.Single(harness.CertificationAuthorityClient.Submissions).ConfigurationString);
    }

    /// <summary>What the adapter throws when the CA answers CERTSRV_E_ENROLL_DENIED: reached, and refusing this identity.</summary>
    private static EnrollmentRefusedException Refusal(string certificationAuthority) =>
        new($"Certification Authority '{certificationAuthority}' refused to let the Enrollment Identity request certificates.", EnrollDenied, null);

    private const int EnrollDenied = unchecked((int)0x80094011);

    [Fact]
    public async Task A_Certification_Authority_that_refuses_the_Enrollment_Identity_is_passed_over_and_stays_reachable()
    {
        // The directory copy of the CA's permissions can lag behind the CA itself; the refusal is
        // then learned at submission. It is an answer, about this CA's own permission, so the next
        // publisher is tried and nothing says this one is down (ADR 0061). It is marked Refused, so
        // no later Order asks it again until a probe it answers says otherwise (ADR 0061).
        using AcmeServerHarness harness = Harness();
        harness.CertificationAuthorityClient.SubmitFailures[s_contoso] = Refusal(Contoso);
        await harness.RunAllCyclesAsync(TestContext.Current.CancellationToken);
        using AcmeTestClient client = new(harness);
        await client.RegisterAsync(TestContext.Current.CancellationToken);

        // The choice between the two is random, so issue until Contoso has been asked and refused;
        // a fixed number of Orders leaves a chance that it never is.
        for (int attempt = 0; attempt < 64 && harness.AuditSink.Of(AuditEvents.PublishedTemplateNotServable).Count == 0; attempt++)
        {
            Assert.Equal(HttpStatusCode.OK, (await IssueAsync(harness, client, TestContext.Current.CancellationToken)).StatusCode);
        }

        for (int attempt = 0; attempt < 5; attempt++)
        {
            Assert.Equal(HttpStatusCode.OK, (await IssueAsync(harness, client, TestContext.Current.CancellationToken)).StatusCode);
        }

        AcmeResponse ready = await AcmeTestClient.ReadinessAsync(harness, TestContext.Current.CancellationToken);
        Assert.All(harness.CertificationAuthorityClient.Submissions, submission => Assert.Equal(s_fabrikam, submission.ConfigurationString));
        Assert.Contains(
            """{"name":"CONTOSO-ISSUING-CA","status":"healthy","probedAt":"2026-03-01T12:00:00Z","detail":"The Certification Authority was reached and refuses to let this ACME Server request certificates; none of its Certificate Templates is served there. It said: """,
            ready.Body);
        Assert.Contains("""{"certificationAuthority":"CONTOSO-ISSUING-CA","certificateTemplate":"AcmeWebServer","certificateTemplateOid":"1.3.6.1.4.1.311.21.8.1000.3356447620","servable":false,"defect":"CertificationAuthorityEnrollPermissionMissing","detail":""", ready.Body);
        Assert.Contains("the copy of its permissions in the directory does", ready.Body);
        Assert.Equal(
            "CertificationAuthorityEnrollPermissionMissing",
            harness.AuditSink.One(AuditEvents.PublishedTemplateNotServable).Field(AuditFieldNames.Reason));
    }

    [Fact]
    public async Task A_Certification_Authority_that_Refuses_the_probe_is_not_submitted_to_and_stays_healthy()
    {
        // The probe is subject to the CA's Enroll permission as a submission is, so maintenance
        // mode is learned from the CA itself before any Order finds out (ADR 0061).
        using AcmeServerHarness harness = Harness();
        harness.CertificationAuthorityClient.ProbeFailures[s_contoso] = Refusal(Contoso);
        await harness.RunAllCyclesAsync(TestContext.Current.CancellationToken);
        using AcmeTestClient client = new(harness);
        await client.RegisterAsync(TestContext.Current.CancellationToken);

        for (int attempt = 0; attempt < 5; attempt++)
        {
            Assert.Equal(HttpStatusCode.OK, (await IssueAsync(harness, client, TestContext.Current.CancellationToken)).StatusCode);
        }

        AcmeResponse ready = await AcmeTestClient.ReadinessAsync(harness, TestContext.Current.CancellationToken);
        Assert.All(harness.CertificationAuthorityClient.Submissions, submission => Assert.Equal(s_fabrikam, submission.ConfigurationString));
        Assert.Contains("""{"name":"CONTOSO-ISSUING-CA","status":"healthy",""", ready.Body);
        Assert.DoesNotContain("\"status\":\"degraded\"", ready.Body);

        // Once the CA answers again, it is served again.
        harness.CertificationAuthorityClient.ProbeFailures.Clear();
        harness.Clock.Advance(TimeSpan.FromMinutes(1));
        await harness.RunAllCyclesAsync(TestContext.Current.CancellationToken);

        Assert.Equal(2, harness.AuditSink.Written.Count(written => written.Id == AuditEvents.PublishedTemplateServable.Id && written.Field(AuditFieldNames.CertificationAuthority) == Contoso));
    }

    [Fact]
    public async Task A_template_a_Certification_Authority_has_not_loaded_is_not_submitted_to_it()
    {
        using AcmeServerHarness harness = Harness();
        harness.CertificationAuthorityClient.LoadedTemplates[s_contoso] = ["User"];
        harness.CertificationAuthorityClient.LoadedTemplates[s_fabrikam] = [TemplateName.ToUpperInvariant()];
        await harness.RunAllCyclesAsync(TestContext.Current.CancellationToken);
        using AcmeTestClient client = new(harness);
        await client.RegisterAsync(TestContext.Current.CancellationToken);

        for (int attempt = 0; attempt < 5; attempt++)
        {
            Assert.Equal(HttpStatusCode.OK, (await IssueAsync(harness, client, TestContext.Current.CancellationToken)).StatusCode);
        }

        AcmeResponse ready = await AcmeTestClient.ReadinessAsync(harness, TestContext.Current.CancellationToken);
        Assert.All(harness.CertificationAuthorityClient.Submissions, submission => Assert.Equal(s_fabrikam, submission.ConfigurationString));
        Assert.Contains("""{"certificationAuthority":"CONTOSO-ISSUING-CA","certificateTemplate":"AcmeWebServer","certificateTemplateOid":"1.3.6.1.4.1.311.21.8.1000.3356447620","servable":false,"defect":"CertificateTemplateNotLoadedByCertificationAuthority","detail":""", ready.Body);
        Assert.Contains("""{"certificationAuthority":"FABRIKAM-ISSUING-CA","certificateTemplate":"AcmeWebServer","certificateTemplateOid":"1.3.6.1.4.1.311.21.8.1000.3356447620","servable":true""", ready.Body);
    }

    [Fact]
    public async Task When_every_Certification_Authority_refuses_the_Enrollment_Identity_the_Order_fails_as_a_denial_naming_the_permission()
    {
        using AcmeServerHarness harness = Harness();
        harness.CertificationAuthorityClient.SubmitFailures[s_contoso] = Refusal(Contoso);
        harness.CertificationAuthorityClient.SubmitFailures[s_fabrikam] = Refusal(Fabrikam);
        using AcmeTestClient client = new(harness);
        await client.RegisterAsync(TestContext.Current.CancellationToken);

        AcmeResponse failed = await IssueAsync(harness, client, TestContext.Current.CancellationToken);

        Assert.Equal(HttpStatusCode.Forbidden, failed.StatusCode);
        Assert.Equal(
            """{"type":"https://docs.tamemycerts.com/acme-server/problems/certificationAuthorityDenied","detail":"No Certification Authority would let this ACME Server request certificates. An administrator of this ACME Server can see the cause in its Readiness Report and Diagnostic Log. Place a new Order once it is resolved.","status":403}""",
            failed.Body);
        Assert.DoesNotContain("CONTOSO", failed.Body);
        Assert.DoesNotContain("FABRIKAM", failed.Body);
        Assert.DoesNotContain("refused", failed.Body);
        Assert.Empty(harness.CertificationAuthorityClient.Submissions);
        AuditEvent denied = harness.AuditSink.One(AuditEvents.CertificationAuthorityDenied);
        Assert.Equal(EnrollDenied.ToString(System.Globalization.CultureInfo.InvariantCulture), denied.Field(AuditFieldNames.DispositionCode));
        Assert.Equal("0", denied.Field(AuditFieldNames.RequestId));
        Assert.Contains("FABRIKAM-ISSUING-CA", denied.Field(AuditFieldNames.DispositionMessage));

        // Each refusal under its own name, in the order they were asked, which is random.
        string contoso = $"{Contoso}: {Refusal(Contoso).Message}";
        string fabrikam = $"{Fabrikam}: {Refusal(Fabrikam).Message}";
        Assert.Contains(denied.Field(AuditFieldNames.DispositionMessage), (string[])[$"{contoso}; {fabrikam}", $"{fabrikam}; {contoso}"]);
        Assert.DoesNotContain("\"status\":\"degraded\"", (await AcmeTestClient.ReadinessAsync(harness, TestContext.Current.CancellationToken)).Body);
    }

    [Fact]
    public async Task When_one_Certification_Authority_refuses_and_the_other_cannot_be_reached_the_Order_fails_naming_both()
    {
        using AcmeServerHarness harness = Harness();
        harness.CertificationAuthorityClient.SubmitFailures[s_contoso] = Refusal(Contoso);
        harness.CertificationAuthorityClient.SubmitFailures[s_fabrikam] = new CertificationAuthorityUnreachableException("Fabrikam is down.");
        using AcmeTestClient client = new(harness);
        await client.RegisterAsync(TestContext.Current.CancellationToken);

        AcmeResponse failed = await IssueAsync(harness, client, TestContext.Current.CancellationToken);

        Assert.Equal(HttpStatusCode.InternalServerError, failed.StatusCode);
        Assert.Contains("\"type\":\"urn:ietf:params:acme:error:serverInternal\"", failed.Body);
        Assert.Contains("No Certification Authority took the request. An administrator of this ACME Server can see the cause in its Readiness Report and Diagnostic Log.", failed.Body);
        Assert.DoesNotContain("CONTOSO", failed.Body);
        Assert.DoesNotContain("FABRIKAM", failed.Body);
        Assert.Contains(" Place a new Order.", failed.Body);
        Assert.Empty(harness.AuditSink.Of(AuditEvents.CertificationAuthorityDenied));
    }

    [Fact]
    public async Task A_denial_settles_the_Order_and_no_other_Certification_Authority_is_asked()
    {
        // A second Certification Authority with the same template and policy would say the same
        // (ADR 0061, ADR 0039).
        using AcmeServerHarness harness = Harness();
        harness.CertificationAuthorityClient.NextResult = CertificateSubmissionResult.Denied(4711, "Denied by policy module.", 0);
        using AcmeTestClient client = new(harness);
        await client.RegisterAsync(TestContext.Current.CancellationToken);

        AcmeResponse denied = await IssueAsync(harness, client, TestContext.Current.CancellationToken);

        Assert.Equal(HttpStatusCode.Forbidden, denied.StatusCode);
        Assert.Contains("certificationAuthorityDenied", denied.Body);
        Assert.Single(harness.CertificationAuthorityClient.Submissions);
    }

    [Fact]
    public async Task A_failure_the_CA_answered_settles_the_Order_and_leaves_the_CA_reachable()
    {
        // The port reports an answer it could not read in full as a failure with the request
        // identifier, not as a CA it never reached: the request row exists at that one, so the same
        // request goes to no other, and nothing says the CA is down (ADR 0061).
        using AcmeServerHarness harness = Harness();
        harness.CertificationAuthorityClient.NextResult = CertificateSubmissionResult.Failed(
            4711,
            "Disposition Error, but reading the answer failed: Object reference not set to an instance of an object.",
            lastStatus: 0);
        using AcmeTestClient client = new(harness);
        await client.RegisterAsync(TestContext.Current.CancellationToken);

        AcmeResponse failed = await IssueAsync(harness, client, TestContext.Current.CancellationToken);
        AcmeResponse ready = await AcmeTestClient.ReadinessAsync(harness, TestContext.Current.CancellationToken);

        Assert.Equal(HttpStatusCode.InternalServerError, failed.StatusCode);
        Assert.Single(harness.CertificationAuthorityClient.Submissions);
        Assert.Empty(harness.AuditSink.Of(AuditEvents.CertificationAuthorityUnreachable));
        Assert.DoesNotContain("could not be reached", ready.Body, StringComparison.Ordinal);
    }
}
