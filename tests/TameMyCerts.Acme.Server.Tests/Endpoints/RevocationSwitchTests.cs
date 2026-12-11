using System.Buffers.Text;
using System.Net;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using TameMyCerts.Acme.Domain.Administration;
using TameMyCerts.Acme.Domain.Auditing;
using TameMyCerts.Acme.Domain.Issuance;
using TameMyCerts.Acme.Server.Issuance;
using TameMyCerts.Acme.Server.Tests.Fakes;
using TameMyCerts.Acme.Server.Tests.Harness;

namespace TameMyCerts.Acme.Server.Tests.Endpoints;

/// <summary>
/// Revocation is opt-in (ADR 0004): <c>Acme:Revocation:Enabled</c> ships off. While it is off
/// <c>revokeCert</c> stays in the directory and refuses, the ACME Server does not clean up after
/// itself by revoking, and the Readiness Endpoint leaves the administration interface alone;
/// while it is on, the interface is probed and a blocked one degrades the Certification Authority.
/// </summary>
public sealed class RevocationSwitchTests
{
    private const string CertificationAuthority = "CONTOSO-ISSUING-CA";
    private const string DnsName = "www.example.test";
    private const string RevokeCertUrl = AcmeServerHarness.BaseUrl + "/acme/revoke-cert";
    private const string Switch = "Acme:Revocation:Enabled";

    private const string RefusalBody =
        """{"type":"urn:ietf:params:acme:error:unauthorized","detail":"Revocation through ACME is disabled on this server. Ask the PKI administrator to revoke the certificate at the Certification Authority.","status":403}""";

    private static AcmeServerHarness Harness(bool revocationEnabled = true) =>
        new AcmeServerHarness()
            .WithCertificationAuthority(CertificationAuthority, new CertificateTemplateSpec("AcmeWebServer"))
            .WithSetting(Switch, revocationEnabled ? "true" : "false");

    private static string Payload(X509Certificate2 certificate) =>
        $$"""{"certificate":"{{Base64Url.EncodeToString(certificate.RawData)}}"}""";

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
    public void Revocation_ships_disabled()
    {
        using AcmeServerHarness harness = new AcmeServerHarness()
            .WithCertificationAuthority(CertificationAuthority, new CertificateTemplateSpec("AcmeWebServer"))
            .WithSetting(Switch, null);

        Assert.False(harness.Services
            .GetRequiredService<Microsoft.Extensions.Options.IOptionsMonitor<TameMyCerts.Acme.Server.Revocation.RevocationOptions>>()
            .CurrentValue.Enabled);
    }

    [Fact]
    public async Task The_directory_lists_revokeCert_while_revocation_is_disabled()
    {
        // Client libraries treat the field as mandatory (RFC 8555 §7.1.1).
        using AcmeServerHarness harness = Harness(revocationEnabled: false);
        using AcmeTestClient client = new(harness);

        AcmeResponse directory = await client.GetAsync(AcmeServerHarness.BaseUrl + "/acme/directory", TestContext.Current.CancellationToken);

        Assert.Contains("\"revokeCert\":\"" + RevokeCertUrl + "\"", directory.Body);
    }

    [Fact]
    public async Task The_Account_that_ordered_a_certificate_is_refused_as_unauthorized_while_revocation_is_disabled()
    {
        using AcmeServerHarness harness = Harness();
        using AcmeTestClient client = new(harness);
        using ECDsa key = CertificateSigningRequests.NewKey();
        X509Certificate2 certificate = await client.ObtainCertificateAsync(harness, key, TestContext.Current.CancellationToken, DnsName);
        harness.ReloadConfiguration(Switch, "false");

        AcmeResponse refused = await client.PostAsync(RevokeCertUrl, Payload(certificate), TestContext.Current.CancellationToken);

        Assert.Equal(HttpStatusCode.Forbidden, refused.StatusCode);
        Assert.Equal("application/problem+json", refused.ContentType);
        Assert.Equal(RefusalBody, refused.Body);
        Assert.Empty(harness.CertificationAuthorityClient.Revocations);
        Assert.Empty(harness.AuditSink.Of(AuditEvents.CertificateRevoked));
    }

    [Fact]
    public async Task Whoever_holds_the_certificate_s_key_is_refused_the_same_way_while_revocation_is_disabled()
    {
        using AcmeServerHarness harness = Harness(revocationEnabled: false);
        using AcmeTestClient owner = new(harness);
        using ECDsa key = CertificateSigningRequests.NewKey();
        X509Certificate2 certificate = await owner.ObtainCertificateAsync(harness, key, TestContext.Current.CancellationToken, DnsName);
        using AcmeTestClient responder = new(harness, AcmeSigningKey.FromEcdsa(key));

        AcmeResponse refused = await responder.PostAsync(RevokeCertUrl, Payload(certificate), TestContext.Current.CancellationToken);

        Assert.Equal(HttpStatusCode.Forbidden, refused.StatusCode);
        Assert.Equal(RefusalBody, refused.Body);
        Assert.Empty(harness.CertificationAuthorityClient.Revocations);
    }

    [Fact]
    public async Task A_certificate_this_server_never_issued_is_refused_as_disabled_and_writes_no_Audit_Event()
    {
        // The switch is answered before the Issuance Record is looked for, so a server that does not
        // revoke has no refusal worth an Audit Event, and no permit of the refusal limit is spent.
        using AcmeServerHarness harness = Harness(revocationEnabled: false);
        using ECDsa key = CertificateSigningRequests.NewKey();
        X509Certificate2 stranger = harness.CertificationAuthorityClient.IssueBesideAcme(
            CertificateSigningRequests.WithoutSubject(key, "intranet.example.test"));
        using AcmeTestClient client = new(harness, AcmeSigningKey.FromEcdsa(key));

        AcmeResponse refused = await client.PostAsync(RevokeCertUrl, Payload(stranger), TestContext.Current.CancellationToken);

        Assert.Equal(RefusalBody, refused.Body);
        Assert.Empty(harness.AuditSink.Of(AuditEvents.RevocationRefused));
    }

    [Fact]
    public async Task Enabling_revocation_in_the_settings_file_takes_effect_without_a_restart()
    {
        using AcmeServerHarness harness = Harness(revocationEnabled: false);
        using AcmeTestClient client = new(harness);
        using ECDsa key = CertificateSigningRequests.NewKey();
        X509Certificate2 certificate = await client.ObtainCertificateAsync(harness, key, TestContext.Current.CancellationToken, DnsName);
        AcmeResponse before = await client.PostAsync(RevokeCertUrl, Payload(certificate), TestContext.Current.CancellationToken);

        harness.ReloadConfiguration(Switch, "true");
        AcmeResponse after = await client.PostAsync(RevokeCertUrl, Payload(certificate), TestContext.Current.CancellationToken);

        Assert.Equal(HttpStatusCode.Forbidden, before.StatusCode);
        Assert.Equal(HttpStatusCode.OK, after.StatusCode);
        Assert.Single(harness.CertificationAuthorityClient.Revocations);
    }

    [Theory]
    [InlineData("a name the Order never covered", "its subject alternative names are evil.example.test, www.example.test but the Order is for www.example.test")]
    [InlineData("a CA certificate", "its basic constraints make it a CA certificate")]
    [InlineData("a common name the Order never covered", "its common name 'evil.example.test' is not among the Order's Identifiers")]
    public async Task A_mismatched_certificate_is_not_revoked_while_revocation_is_disabled_and_the_Order_still_fails(string fault, string mismatch)
    {
        using AcmeServerHarness harness = Harness(revocationEnabled: false);
        using AcmeTestClient client = new(harness);
        (AcmeResponse order, byte[] csr) = await ReadyOrderAsync(harness, client, TestContext.Current.CancellationToken);

        if (fault == "a CA certificate")
        {
            harness.CertificationAuthorityClient.BasicConstraints = new X509BasicConstraintsExtension(true, false, 0, true);
        }
        else if (fault == "a common name the Order never covered")
        {
            harness.CertificationAuthorityClient.Subject = new X500DistinguishedName("CN=evil.example.test");
        }
        else
        {
            harness.CertificationAuthorityClient.AdditionalDnsName = "evil.example.test";
        }

        AcmeResponse finalized = await client.FinalizeAsync(order, csr, TestContext.Current.CancellationToken);
        AcmeResponse polled = await client.PostAsync(order.Location!, "", TestContext.Current.CancellationToken);

        X509Certificate2 issued = Assert.Single(harness.CertificationAuthorityClient.Issued);
        Assert.Equal(HttpStatusCode.Forbidden, finalized.StatusCode);
        Assert.Equal(
            """{"type":"https://docs.tamemycerts.com/acme-server/problems/certificationAuthorityDenied","detail":"The Certification Authority denied the request.","status":403}""",
            finalized.Body);
        Assert.DoesNotContain("revocation", finalized.Body, StringComparison.OrdinalIgnoreCase);
        Assert.StartsWith("""{"status":"invalid",""", polled.Body);
        Assert.Empty(harness.CertificationAuthorityClient.Revocations);

        AuditEvent rejected = harness.AuditSink.One(AuditEvents.IssuedCertificateVerificationFailed);
        Assert.Equal(mismatch, rejected.Field(AuditFieldNames.Mismatch));
        Assert.Equal(issued.SerialNumber, rejected.Field(AuditFieldNames.CertificateSerialNumber));
        Assert.Equal(CertificationAuthority, rejected.Field(AuditFieldNames.CertificationAuthority));
        Assert.Equal(OrderFinalization.RequiresManualRevocationOutcome, rejected.Field(AuditFieldNames.RevocationOutcome));
        Assert.Equal(string.Empty, rejected.Field(AuditFieldNames.RevocationFailureReason));
        Assert.Empty(harness.AuditSink.Of(AuditEvents.CertificateRevoked));

        LogCaptureEntry logged = Assert.Single(
            harness.Log.Entries,
            entry => entry.Message.Contains("requires manual revocation", StringComparison.Ordinal));
        Assert.Equal(LogLevel.Error, logged.Level);
        Assert.Contains(issued.SerialNumber, logged.Message);
        Assert.Contains(CertificationAuthority, logged.Message);
    }

    [Fact]
    public async Task A_certificate_issued_after_its_Order_was_given_up_is_left_for_the_administrator_while_revocation_is_disabled()
    {
        using AcmeServerHarness harness = Harness(revocationEnabled: false);
        using AcmeTestClient client = new(harness);
        (AcmeResponse order, byte[] csr) = await ReadyOrderAsync(harness, client, TestContext.Current.CancellationToken);
        harness.CertificationAuthorityClient.WhileSubmitting = async _ =>
        {
            harness.Clock.Advance(TimeSpan.FromMinutes(5));
            await harness.RunAllCyclesAsync(TestContext.Current.CancellationToken);
        };

        await client.FinalizeAsync(order, csr, TestContext.Current.CancellationToken);

        X509Certificate2 issued = Assert.Single(harness.CertificationAuthorityClient.Issued);
        Assert.Empty(harness.CertificationAuthorityClient.Revocations);
        Assert.Empty(harness.AuditSink.Of(AuditEvents.CertificateRevoked));
        IReadOnlyList<AuditEvent> orphans = harness.AuditSink.Of(AuditEvents.SubmissionOrphaned);
        Assert.Equal(issued.SerialNumber, orphans[^1].Field(AuditFieldNames.CertificateSerialNumber));
        Assert.Equal(CertificationAuthority, orphans[^1].Field(AuditFieldNames.CertificationAuthority));
        Assert.Contains(
            harness.Log.Entries,
            entry => entry.Level == LogLevel.Error
                && entry.Message.Contains("requires manual revocation", StringComparison.Ordinal)
                && entry.Message.Contains(issued.SerialNumber, StringComparison.Ordinal));
    }

    [Fact]
    public async Task A_host_without_the_AD_CS_administration_library_neither_loads_it_nor_raises_its_condition_while_revocation_is_disabled()
    {
        using AcmeServerHarness harness = Harness(revocationEnabled: false);
        harness.CertificationAuthorityClient.AdministrationUnavailable =
            new InvalidOperationException("The AD CS administration library (certadm.dll) could not be loaded on this host.");

        using HttpClient client = harness.CreateClient();
        await harness.RunAllCyclesAsync(TestContext.Current.CancellationToken);

        Assert.Equal(0, harness.CertificationAuthorityClient.AdministrationVerifications);
        Assert.Empty(harness.AdminEventSink.Of(AdminEvents.AdministrationLibraryNotLoaded));
        Assert.Empty(harness.CertificationAuthorityClient.AdministrationProbes);
    }

    [Fact]
    public async Task The_administration_interface_is_not_looked_at_while_revocation_is_disabled()
    {
        using AcmeServerHarness harness = Harness(revocationEnabled: false);
        harness.CertificationAuthorityClient.AdministrationProbeFailure = new InvalidOperationException("The RPC server is unavailable.");

        await harness.RunAllCyclesAsync(TestContext.Current.CancellationToken);
        AcmeResponse ready = await AcmeTestClient.ReadinessAsync(harness, TestContext.Current.CancellationToken);

        Assert.Empty(harness.CertificationAuthorityClient.AdministrationProbes);
        Assert.Contains("""{"name":"CONTOSO-ISSUING-CA","status":"healthy","probedAt":"2026-03-01T12:00:00Z"}""", ready.Body);
    }

    [Fact]
    public async Task A_reachable_administration_interface_leaves_the_Certification_Authority_healthy()
    {
        using AcmeServerHarness harness = Harness();

        await harness.RunAllCyclesAsync(TestContext.Current.CancellationToken);
        AcmeResponse ready = await AcmeTestClient.ReadinessAsync(harness, TestContext.Current.CancellationToken);

        Assert.Equal(AcmeServerHarness.ConfigurationStringOf(CertificationAuthority), Assert.Single(harness.CertificationAuthorityClient.AdministrationProbes));
        Assert.Empty(harness.CertificationAuthorityClient.Submissions);
        Assert.Empty(harness.CertificationAuthorityClient.Revocations);
        Assert.Contains("""{"name":"CONTOSO-ISSUING-CA","status":"healthy","probedAt":"2026-03-01T12:00:00Z"}""", ready.Body);
    }

    [Fact]
    public async Task A_blocked_administration_interface_degrades_the_Certification_Authority_naming_it_and_TCP_445_without_making_it_unhealthy()
    {
        using AcmeServerHarness harness = Harness();
        harness.CertificationAuthorityClient.AdministrationProbeFailure = new InvalidOperationException("The RPC server is unavailable.");

        await harness.RunAllCyclesAsync(TestContext.Current.CancellationToken);
        AcmeResponse ready = await AcmeTestClient.ReadinessAsync(harness, TestContext.Current.CancellationToken);

        Assert.Equal(HttpStatusCode.OK, ready.StatusCode);
        Assert.Contains(
            """"certificationAuthorities":[{"name":"CONTOSO-ISSUING-CA","status":"degraded","probedAt":"2026-03-01T12:00:00Z","detail":"Revocation is enabled, but the Certification Authority's administration interface could not be used, so revoking a certificate there will fail. Revocation goes over RPC on named pipes, TCP port 445, which issuance does not use and a firewall may block: open it from this host to the Certification Authority. It said: The RPC server is unavailable."}]"""",
            ready.Body.Replace("\\u0027", "'"));
        Assert.StartsWith("""{"status":"degraded",""", ready.Body);
        Assert.Contains(
            harness.Log.Entries,
            entry => entry.Level == LogLevel.Warning && entry.Message.Contains("administration interface", StringComparison.Ordinal));
    }

    [Fact]
    public async Task An_administration_interface_that_can_be_used_again_is_announced_and_the_Certification_Authority_is_healthy()
    {
        using AcmeServerHarness harness = Harness();
        harness.CertificationAuthorityClient.AdministrationProbeFailure = new InvalidOperationException("The RPC server is unavailable.");
        await harness.RunAllCyclesAsync(TestContext.Current.CancellationToken);
        DateTimeOffset failedAt = harness.Clock.GetUtcNow();

        harness.CertificationAuthorityClient.AdministrationProbeFailure = null;
        harness.Clock.Advance(TimeSpan.FromMinutes(1));
        await harness.RunAllCyclesAsync(TestContext.Current.CancellationToken);
        AcmeResponse ready = await AcmeTestClient.ReadinessAsync(harness, TestContext.Current.CancellationToken);

        Assert.Single(harness.AuditSink.Of(AuditEvents.CertificationAuthorityAdministrationUnusable));
        AuditEvent usable = harness.AuditSink.One(AuditEvents.CertificationAuthorityAdministrationUsable);
        Assert.Equal(AuditEvents.Timestamp(failedAt.UtcDateTime), usable.Field(AuditFieldNames.UnusableSince));
        Assert.Contains("""{"name":"CONTOSO-ISSUING-CA","status":"healthy","probedAt":"2026-03-01T12:01:00Z"}""", ready.Body);
    }

    [Fact]
    public async Task A_denied_administration_interface_degrades_the_Certification_Authority_naming_the_officer_right_and_no_port()
    {
        using AcmeServerHarness harness = Harness();
        harness.CertificationAuthorityClient.AdministrationProbeFailure = new AdministrationDeniedException(
            "Certification Authority 'ca' answered and refused this ACME Server's identity its administration interface: the identity " +
            "lacks 'Issue and Manage Certificates' there, so revocation will fail. Grant that right on the Certification Authority's " +
            "Security tab (not 'Manage CA').",
            new UnauthorizedAccessException("Access is denied."));

        await harness.RunAllCyclesAsync(TestContext.Current.CancellationToken);
        AcmeResponse ready = await AcmeTestClient.ReadinessAsync(harness, TestContext.Current.CancellationToken);

        string body = ready.Body.Replace("\\u0027", "'");
        Assert.Equal(HttpStatusCode.OK, ready.StatusCode);
        Assert.Contains(
            """{"name":"CONTOSO-ISSUING-CA","status":"degraded","probedAt":"2026-03-01T12:00:00Z","detail":"Revocation is enabled, but the Certification Authority answered and refused this ACME Server's identity its administration interface: the identity lacks 'Issue and Manage Certificates' there, so revoking a certificate will fail. Grant that right on the Certification Authority's Security tab (not 'Manage CA'). It said: """,
            body);
        Assert.DoesNotContain("445", body);
        Assert.DoesNotContain("Read permission", body);
        Assert.Contains(
            harness.Log.Entries,
            entry => entry.Level == LogLevel.Warning
                && entry.Message.Contains("refused this ACME Server's identity its administration interface", StringComparison.Ordinal)
                && !entry.Message.Contains("445", StringComparison.Ordinal));
    }

    [Fact]
    public async Task A_Certification_Authority_that_refused_the_Enrollment_Identity_also_reports_its_blocked_administration_interface()
    {
        using AcmeServerHarness harness = Harness();
        harness.ActiveDirectory.SetEnrollPermitted(CertificationAuthority, permitted: false);
        harness.CertificationAuthorityClient.ProbeFailure = new EnrollmentRefusedException("Access is denied.", unchecked((int)0x80070005), new InvalidOperationException());
        harness.CertificationAuthorityClient.AdministrationProbeFailure = new InvalidOperationException("The RPC server is unavailable.");

        await harness.RunAllCyclesAsync(TestContext.Current.CancellationToken);
        AcmeResponse ready = await AcmeTestClient.ReadinessAsync(harness, TestContext.Current.CancellationToken);

        Assert.Contains("refuses to let this ACME Server request certificates", ready.Body);
        Assert.Contains("It said: Access is denied.", ready.Body);
        Assert.Contains("TCP port 445", ready.Body);
    }

    [Fact]
    public async Task A_Certification_Authority_that_cannot_be_reached_at_all_is_not_asked_about_its_administration_interface()
    {
        using AcmeServerHarness harness = Harness();
        harness.CertificationAuthorityClient.ProbeFailure = new InvalidOperationException("The RPC server is unavailable.");

        await harness.RunAllCyclesAsync(TestContext.Current.CancellationToken);

        Assert.Empty(harness.CertificationAuthorityClient.AdministrationProbes);
    }

    [Fact]
    public async Task One_Certification_Authority_with_a_blocked_administration_interface_does_not_degrade_another()
    {
        using AcmeServerHarness harness = Harness()
            .WithCertificationAuthority("CONTOSO-LAB-CA", new CertificateTemplateSpec("AcmeWebServer"));
        harness.CertificationAuthorityClient.AdministrationProbeFailures[AcmeServerHarness.ConfigurationStringOf("CONTOSO-LAB-CA")] =
            new InvalidOperationException("The RPC server is unavailable.");

        await harness.RunAllCyclesAsync(TestContext.Current.CancellationToken);
        AcmeResponse ready = await AcmeTestClient.ReadinessAsync(harness, TestContext.Current.CancellationToken);

        Assert.Contains("""{"name":"CONTOSO-ISSUING-CA","status":"healthy","probedAt":"2026-03-01T12:00:00Z"}""", ready.Body);
        Assert.Contains("""{"name":"CONTOSO-LAB-CA","status":"degraded",""", ready.Body);
    }

    [Fact]
    public async Task Turning_revocation_off_after_a_failed_probe_clears_the_report_at_once()
    {
        using AcmeServerHarness harness = Harness();
        harness.CertificationAuthorityClient.AdministrationProbeFailure = new InvalidOperationException("The RPC server is unavailable.");
        await harness.RunAllCyclesAsync(TestContext.Current.CancellationToken);

        harness.ReloadConfiguration(Switch, "false");
        AcmeResponse ready = await AcmeTestClient.ReadinessAsync(harness, TestContext.Current.CancellationToken);

        Assert.Contains("""{"name":"CONTOSO-ISSUING-CA","status":"healthy","probedAt":"2026-03-01T12:00:00Z"}""", ready.Body);
    }

    [Fact]
    public async Task An_administration_probe_interrupted_at_shutdown_is_not_a_blocked_interface()
    {
        using AcmeServerHarness harness = Harness();
        harness.CertificationAuthorityClient.AdministrationProbeFailure = new OperationCanceledException();

        TameMyCerts.Acme.Domain.BackgroundWork.BackgroundCycleReport report =
            await harness.RunAllCyclesAsync(TestContext.Current.CancellationToken);

        Assert.False(report.Succeeded);
    }
}
