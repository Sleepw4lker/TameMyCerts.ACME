using System.Net;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Time.Testing;
using TameMyCerts.Acme.Domain.Administration;
using TameMyCerts.Acme.Domain.Auditing;
using TameMyCerts.Acme.Domain.Issuance;
using TameMyCerts.Acme.Domain.Orders;
using TameMyCerts.Acme.Persistence;
using TameMyCerts.Acme.Server.Administration;
using TameMyCerts.Acme.Server.Tests.Fakes;
using TameMyCerts.Acme.Server.Tests.Harness;

namespace TameMyCerts.Acme.Server.Tests.Administration;

/// <summary>
/// A certificate an administrator must revoke or find by hand is one Admin Event, 6016, with the
/// command that does it; each Certification Authority writes at most ten an hour, and one 6017
/// counts the rest (ADR 0009).
/// </summary>
public sealed class ManualCertificateActionsTests
{
    private const string CertificationAuthorityName = "CONTOSO-ISSUING-CA";
    private const string ConfigurationString = "ca.example.test\\CONTOSO-ISSUING-CA";

    private readonly FakeTimeProvider _clock = new(new DateTimeOffset(2026, 12, 5, 8, 0, 0, TimeSpan.Zero));
    private readonly FakeAdminEventSink _sink = new();
    private readonly ManualCertificateActions _actions;

    public ManualCertificateActionsTests() =>
        _actions = new ManualCertificateActions(
            new AdminEventFloodControl(_sink, _clock, NullLogger<AdminEventFloodControl>.Instance),
            new CorrelationContext(NullLogger<CorrelationContext>.Instance),
            _clock);

    private static ManualCertificateAction Action(string certificationAuthority, string serialNumber) =>
        new(certificationAuthority, serialNumber, 4711, "order1", ManualCertificateActionCause.CertificateDoesNotMatchOrder, "RevocationFailed", ConfigurationString);

    [Fact]
    public void A_certificate_with_its_serial_number_is_written_with_the_command_that_revokes_it()
    {
        _actions.Report(Action(CertificationAuthorityName, "01AB"));

        AdminEvent written = Assert.Single(_sink.Of(AdminEvents.CertificateRequiresManualAction));
        Assert.Equal(AdminEventLevel.Error, written.Level);
        Assert.Equal(CertificationAuthorityName, written.Field(AdminFieldNames.CertificationAuthority));
        Assert.Equal("01AB", written.Field(AdminFieldNames.CertificateSerialNumber));
        Assert.Equal("4711", written.Field(AdminFieldNames.RequestId));
        Assert.Equal("order1", written.Field(AdminFieldNames.OrderId));
        Assert.Equal("CertificateDoesNotMatchOrder", written.Field(AdminFieldNames.Cause));
        Assert.Equal("RevocationFailed", written.Field(AdminFieldNames.RevocationOutcome));
        Assert.Equal("certutil -config \"ca.example.test\\CONTOSO-ISSUING-CA\" -revoke 01AB 0", written.Field(AdminFieldNames.Command));
        Assert.Equal("CertificateRequiresManualAction/CONTOSO-ISSUING-CA/01AB", written.Condition);
        Assert.Equal("2026-12-05T08:00:00Z", written.Field(AdminFieldNames.Since));
    }

    [Fact]
    public void The_command_looks_the_serial_number_up_by_request_when_only_the_request_is_known_and_is_absent_with_neither()
    {
        ManualCertificateAction unreadable = new(CertificationAuthorityName, null, 4712, "order2", ManualCertificateActionCause.CertificateUnreadable, null, ConfigurationString);
        ManualCertificateAction orphaned = new(CertificationAuthorityName, null, null, "order3", ManualCertificateActionCause.SubmissionOrphaned, null, null);

        Assert.Equal(
            "certutil -config \"ca.example.test\\CONTOSO-ISSUING-CA\" -view -restrict \"RequestId=4712\" -out \"SerialNumber\", " +
            "then certutil -config \"ca.example.test\\CONTOSO-ISSUING-CA\" -revoke <serial number> 0",
            unreadable.Command);
        Assert.Equal("-", orphaned.Command);

        _actions.Report(orphaned);

        AdminEvent written = Assert.Single(_sink.Of(AdminEvents.CertificateRequiresManualAction));
        Assert.Equal("-", written.Field(AdminFieldNames.CertificateSerialNumber));
        Assert.Equal("-", written.Field(AdminFieldNames.RequestId));
        Assert.Equal("-", written.Field(AdminFieldNames.RevocationOutcome));
        Assert.EndsWith("/order3", written.Condition, StringComparison.Ordinal);
    }

    [Fact]
    public void Each_Certification_Authority_writes_ten_an_hour_and_one_summary_counts_the_rest_when_its_hour_ends()
    {
        for (int index = 0; index < AdminEvents.ManualCertificateActionsPerWindow + 3; index++)
        {
            _actions.Report(Action(CertificationAuthorityName, $"{index:X4}"));
        }

        _actions.Report(Action("CONTOSO-ISSUING-CA2", "FFFF"));
        _actions.FlushSuppressed();

        Assert.Equal(11, _sink.Of(AdminEvents.CertificateRequiresManualAction).Count);
        Assert.Empty(_sink.Of(AdminEvents.CertificatesRequiringManualActionSuppressed));

        _clock.Advance(TimeSpan.FromMinutes(30));
        _actions.Report(Action("CONTOSO-ISSUING-CA3", "EEEE"));
        _clock.Advance(AdminEvents.ManualCertificateActionWindow - TimeSpan.FromMinutes(30));
        _actions.FlushSuppressed();

        AdminEvent summary = Assert.Single(_sink.Of(AdminEvents.CertificatesRequiringManualActionSuppressed));
        Assert.Equal(CertificationAuthorityName, summary.Field(AdminFieldNames.CertificationAuthority));
        Assert.Equal("3", summary.Field(AdminFieldNames.Count));
        Assert.Equal("2026-12-05T08:00:00Z", summary.Field(AdminFieldNames.Since));
        Assert.Equal("2026-12-05T09:00:00Z", summary.Field(AdminFieldNames.Until));

        _actions.Report(Action(CertificationAuthorityName, "1000"));

        Assert.Equal(13, _sink.Of(AdminEvents.CertificateRequiresManualAction).Count);
    }

    [Fact]
    public async Task The_background_cycle_writes_the_summary_once_the_hour_is_over_though_no_certificate_follows()
    {
        using AcmeServerHarness harness = new AcmeServerHarness()
            .WithCertificationAuthority(CertificationAuthorityName, new CertificateTemplateSpec("AcmeWebServer"));
        ManualCertificateActions actions = harness.Services.GetRequiredService<ManualCertificateActions>();

        for (int index = 0; index < AdminEvents.ManualCertificateActionsPerWindow + 2; index++)
        {
            actions.Report(Action(CertificationAuthorityName, $"{index:X4}"));
        }

        harness.Clock.Advance(AdminEvents.ManualCertificateActionWindow);
        await harness.RunBackgroundCycleAsync(TestContext.Current.CancellationToken);

        AdminEvent summary = Assert.Single(harness.AdminEventSink.Of(AdminEvents.CertificatesRequiringManualActionSuppressed));
        Assert.Equal(CertificationAuthorityName, summary.Field(AdminFieldNames.CertificationAuthority));
        Assert.Equal("2", summary.Field(AdminFieldNames.Count));
    }

    [Theory]
    [InlineData(true, "RevocationFailed")]
    [InlineData(false, "RequiresManualRevocation")]
    public async Task A_mismatched_certificate_the_ACME_Server_did_not_revoke_is_written_for_revocation_by_hand(bool revocationEnabled, string outcome)
    {
        using AcmeServerHarness harness = new AcmeServerHarness()
            .WithCertificationAuthority(CertificationAuthorityName, new CertificateTemplateSpec("AcmeWebServer"))
            .WithSetting("Acme:Revocation:Enabled", revocationEnabled ? "true" : "false");
        using AcmeTestClient client = new(harness);
        await client.RegisterAsync(TestContext.Current.CancellationToken);
        AcmeResponse order = await client.MakeReadyAsync(harness, TestContext.Current.CancellationToken, ("dns", "www.example.test"));
        using ECDsa key = CertificateSigningRequests.NewKey();
        harness.CertificationAuthorityClient.OmitSubjectAlternativeNames = true;
        harness.CertificationAuthorityClient.RevokeFailure = new InvalidOperationException("Access is denied.");

        AcmeResponse finalized = await client.FinalizeAsync(order, CertificateSigningRequests.WithoutSubject(key, "www.example.test"), TestContext.Current.CancellationToken);

        Assert.Equal(HttpStatusCode.Forbidden, finalized.StatusCode);
        X509Certificate2 issued = Assert.Single(harness.CertificationAuthorityClient.Issued);
        AdminEvent written = Assert.Single(harness.AdminEventSink.Of(AdminEvents.CertificateRequiresManualAction));
        Assert.Equal(nameof(ManualCertificateActionCause.CertificateDoesNotMatchOrder), written.Field(AdminFieldNames.Cause));
        Assert.Equal(outcome, written.Field(AdminFieldNames.RevocationOutcome));
        Assert.Equal(issued.SerialNumber, written.Field(AdminFieldNames.CertificateSerialNumber));
        Assert.Equal(
            $"certutil -config \"{AcmeServerHarness.ConfigurationStringOf(CertificationAuthorityName)}\" -revoke {issued.SerialNumber} 0",
            written.Field(AdminFieldNames.Command));
        Assert.Equal(harness.AuditSink.One(AuditEvents.IssuedCertificateVerificationFailed).Field(AuditFieldNames.CorrelationId), written.Field(AdminFieldNames.CorrelationId));
    }

    [Fact]
    public async Task A_certificate_that_cannot_be_read_is_written_to_be_looked_up_by_its_request()
    {
        using AcmeServerHarness harness = new AcmeServerHarness()
            .WithCertificationAuthority(CertificationAuthorityName, new CertificateTemplateSpec("AcmeWebServer"));
        using AcmeTestClient client = new(harness);
        await client.RegisterAsync(TestContext.Current.CancellationToken);
        AcmeResponse order = await client.MakeReadyAsync(harness, TestContext.Current.CancellationToken, ("dns", "www.example.test"));
        using ECDsa key = CertificateSigningRequests.NewKey();
        harness.CertificationAuthorityClient.NextResult = CertificateSubmissionResult.Issued(4712, [0x30, 0x00], []);

        await client.FinalizeAsync(order, CertificateSigningRequests.WithoutSubject(key, "www.example.test"), TestContext.Current.CancellationToken);

        AdminEvent written = Assert.Single(harness.AdminEventSink.Of(AdminEvents.CertificateRequiresManualAction));
        Assert.Equal(nameof(ManualCertificateActionCause.CertificateUnreadable), written.Field(AdminFieldNames.Cause));
        Assert.Equal("4712", written.Field(AdminFieldNames.RequestId));
        Assert.Equal("-", written.Field(AdminFieldNames.CertificateSerialNumber));
        Assert.Contains("-restrict \"RequestId=4712\"", written.Field(AdminFieldNames.Command), StringComparison.Ordinal);
    }

    [Fact]
    public async Task An_orphaned_submission_is_written_to_be_found_by_hand()
    {
        using AcmeServerHarness harness = new AcmeServerHarness()
            .WithCertificationAuthority(CertificationAuthorityName, new CertificateTemplateSpec("AcmeWebServer"));
        using AcmeTestClient client = new(harness);
        await client.RegisterAsync(TestContext.Current.CancellationToken);
        AcmeResponse ready = await client.MakeReadyAsync(harness, TestContext.Current.CancellationToken, ("dns", "www.example.test"));
        string orderId = ready.Location![(ready.Location!.LastIndexOf('/') + 1)..];
        await using (AsyncServiceScope scope = harness.Services.CreateAsyncScope())
        {
            AcmeDbContext database = scope.ServiceProvider.GetRequiredService<AcmeDbContext>();
            Order order = database.Orders.Single(candidate => candidate.Id == orderId);
            order.CertificateTemplateName = "AcmeWebServer";
            order.CertificateTemplateOid = TestOids.For("AcmeWebServer");
            order.BeginSubmission("00ff", CertificationAuthorityName, harness.Clock.GetUtcNow().UtcDateTime);
            await database.SaveChangesAsync(TestContext.Current.CancellationToken);
        }

        harness.Clock.Advance(Order.SubmissionTimeout + TimeSpan.FromMinutes(1));
        await harness.RunBackgroundCycleAsync(TestContext.Current.CancellationToken);

        AdminEvent written = Assert.Single(harness.AdminEventSink.Of(AdminEvents.CertificateRequiresManualAction));
        Assert.Equal(nameof(ManualCertificateActionCause.SubmissionOrphaned), written.Field(AdminFieldNames.Cause));
        Assert.Equal(orderId, written.Field(AdminFieldNames.OrderId));
        Assert.Equal("-", written.Field(AdminFieldNames.Command));
    }
}
