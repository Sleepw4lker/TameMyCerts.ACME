using System.Net;
using System.Security.Cryptography;
using TameMyCerts.Acme.Domain.Administration;
using TameMyCerts.Acme.Domain.Auditing;
using TameMyCerts.Acme.Domain.Issuance;
using TameMyCerts.Acme.Server.Tests.Harness;

namespace TameMyCerts.Acme.Server.Tests.Endpoints;

/// <summary>
/// What a finalize or a download tells the Admin channel about the Certification Authority that
/// answered it (ADR 0009), and the Audit Event of a request left pending there. The Certification
/// Authority is faked at the port; everything above it runs for real.
/// </summary>
public sealed class CertificationAuthorityAdminEventIssuanceTests
{
    private const string DnsName = "www.example.test";
    private const string Ca = "CONTOSO-ISSUING-CA";

    private static AcmeServerHarness Harness() =>
        new AcmeServerHarness().WithCertificationAuthority(Ca, new CertificateTemplateSpec("AcmeWebServer"));

    private static async Task<(AcmeResponse Order, byte[] Csr)> ReadyOrderAsync(AcmeServerHarness harness, AcmeTestClient client)
    {
        await client.RegisterAsync(TestContext.Current.CancellationToken);
        AcmeResponse order = await client.MakeReadyAsync(harness, TestContext.Current.CancellationToken, ("dns", DnsName));
        using ECDsa key = CertificateSigningRequests.NewKey();

        return (order, CertificateSigningRequests.WithoutSubject(key, DnsName));
    }

    private static async Task<(AcmeResponse Finalized, AcmeResponse Order, byte[] Csr)> FinalizeAsync(
        AcmeServerHarness harness,
        AcmeTestClient client,
        CertificateSubmissionResult? answer)
    {
        (AcmeResponse order, byte[] csr) = await ReadyOrderAsync(harness, client);
        harness.CertificationAuthorityClient.NextResult = answer;

        return (await client.FinalizeAsync(order, csr, TestContext.Current.CancellationToken), order, csr);
    }

    private static string OrderIdOf(AcmeResponse order) => order.Location![(order.Location!.LastIndexOf('/') + 1)..];

    [Fact]
    public async Task A_request_held_pending_is_Audit_Event_2006_and_Admin_Event_6064()
    {
        using AcmeServerHarness harness = Harness();
        using AcmeTestClient client = new(harness);

        (AcmeResponse finalized, AcmeResponse order, byte[] csr) = await FinalizeAsync(
            harness,
            client,
            CertificateSubmissionResult.Pending(4712, "Taken Under Submission", lastStatus: 0));

        Assert.Equal(HttpStatusCode.InternalServerError, finalized.StatusCode);

        AuditEvent pending = harness.AuditSink.One(AuditEvents.RequestHeldPending);
        Assert.Equal(AuditEventSeverity.Error, pending.Severity);
        Assert.Equal("Pending", pending.Field(AuditFieldNames.Outcome));
        Assert.Equal(Ca, pending.Field(AuditFieldNames.CertificationAuthority));
        Assert.Equal("AcmeWebServer", pending.Field(AuditFieldNames.CertificateTemplate));
        Assert.Equal(client.AccountId, pending.Field(AuditFieldNames.AccountId));
        Assert.Equal(OrderIdOf(order), pending.Field(AuditFieldNames.OrderId));
        Assert.Equal("dns:" + DnsName, pending.Field(AuditFieldNames.Identifiers));
        Assert.Equal("4712", pending.Field(AuditFieldNames.RequestId));
        Assert.Equal(Convert.ToHexStringLower(SHA256.HashData(csr)), pending.Field(AuditFieldNames.CsrHash));
        Assert.Equal("Taken Under Submission", pending.Field(AuditFieldNames.DispositionMessage));
        Assert.Equal("1", pending.Field(AuditFieldNames.IdentifierCount));

        AdminEvent admin = Assert.Single(harness.AdminEventSink.Of(AdminEvents.CertificationAuthorityHeldRequestPending));
        Assert.Equal($"CertificationAuthorityHeldRequestPending/{Ca}/AcmeWebServer", admin.Condition);
        Assert.Equal("4712", admin.Field(AdminFieldNames.RequestId));
        Assert.Equal(OrderIdOf(order), admin.Field(AdminFieldNames.SampleIds));
        Assert.Equal(pending.Field(AuditFieldNames.CorrelationId), admin.Field(AdminFieldNames.CorrelationId));
    }

    [Fact]
    public async Task A_certificate_issued_after_a_request_held_pending_clears_6064_at_once_with_6069()
    {
        using AcmeServerHarness harness = Harness();
        using AcmeTestClient client = new(harness);
        await FinalizeAsync(harness, client, CertificateSubmissionResult.Pending(4712, "Taken Under Submission", lastStatus: 0));
        AdminEvent pending = Assert.Single(harness.AdminEventSink.Of(AdminEvents.CertificationAuthorityHeldRequestPending));

        // The administrator turns off manager approval, and the next finalize is issued.
        using AcmeTestClient other = new(harness);
        (AcmeResponse finalized, _, _) = await FinalizeAsync(harness, other, answer: null);

        Assert.Equal(HttpStatusCode.OK, finalized.StatusCode);
        AdminEvent cleared = Assert.Single(harness.AdminEventSink.Of(AdminEvents.CertificationAuthorityAnswerCleared));
        Assert.Equal(pending.Condition, cleared.Condition);
        Assert.Equal("6064", cleared.Field(AdminFieldNames.ClearedEventId));
        Assert.Equal(
            harness.AuditSink.One(AuditEvents.CertificateIssued).Field(AuditFieldNames.CorrelationId),
            cleared.Field(AdminFieldNames.CorrelationId));
    }

    [Fact]
    public async Task A_failed_request_is_Admin_Event_6065()
    {
        using AcmeServerHarness harness = Harness();
        using AcmeTestClient client = new(harness);

        await FinalizeAsync(harness, client, CertificateSubmissionResult.Failed(4712, "The parameter is incorrect.", unchecked((int)0x80070057)));

        AdminEvent failed = Assert.Single(harness.AdminEventSink.Of(AdminEvents.CertificationAuthorityFailedRequest));
        Assert.Equal("0x80070057", failed.Field(AdminFieldNames.HResult));
        Assert.Equal("The parameter is incorrect.", failed.Field(AdminFieldNames.Detail));
        Assert.Empty(harness.AdminEventSink.Of(AdminEvents.RequestAgentSignatureRefused));
    }

    [Fact]
    public async Task A_certificate_that_cannot_be_read_is_Admin_Event_6066()
    {
        using AcmeServerHarness harness = Harness();
        using AcmeTestClient client = new(harness);

        await FinalizeAsync(harness, client, CertificateSubmissionResult.Issued(4712, [0x30, 0x00], []));

        AdminEvent unreadable = Assert.Single(harness.AdminEventSink.Of(AdminEvents.CertificationAuthorityCertificateUnreadable));
        Assert.Equal("4712", unreadable.Field(AdminFieldNames.RequestId));
        Assert.NotEqual("0x00000000", unreadable.Field(AdminFieldNames.HResult));
    }

    [Fact]
    public async Task A_refused_Request_Agent_signature_is_Admin_Event_6068_and_is_not_counted_as_a_denial()
    {
        using AcmeServerHarness harness = Harness();
        using AcmeTestClient client = new(harness);

        await FinalizeAsync(harness, client, CertificateSubmissionResult.Denied(4712, "Denied by Policy Module", unchecked((int)0x8009480B)));

        AdminEvent refused = Assert.Single(harness.AdminEventSink.Of(AdminEvents.RequestAgentSignatureRefused));
        Assert.Equal(AdminEventLevel.Warning, refused.Level);
        Assert.Equal("0x8009480B", refused.Field(AdminFieldNames.HResult));
        Assert.StartsWith("Denied by Policy Module The Request Agent Certificate that signed", refused.Field(AdminFieldNames.Detail), StringComparison.Ordinal);
        Assert.Empty(harness.AdminEventSink.Of(AdminEvents.CertificationAuthorityDenyingRequests));
    }

    [Fact]
    public async Task A_failed_request_over_the_Request_Agent_signature_is_Admin_Event_6068_rather_than_6065()
    {
        using AcmeServerHarness harness = Harness();
        using AcmeTestClient client = new(harness);

        await FinalizeAsync(harness, client, CertificateSubmissionResult.Failed(4712, "Error", unchecked((int)0x80094809)));

        Assert.Single(harness.AdminEventSink.Of(AdminEvents.RequestAgentSignatureRefused));
        Assert.Empty(harness.AdminEventSink.Of(AdminEvents.CertificationAuthorityFailedRequest));
    }

    [Fact]
    public async Task One_ordinary_denial_raises_nothing_and_one_no_client_can_cause_raises_6062()
    {
        // Below the client failure threshold, so that the one denial is not 6602 either.
        using AcmeServerHarness harness = Harness().WithSetting("Acme:AdminEvents:ClientFailuresInARow", "3");
        using AcmeTestClient client = new(harness);

        await FinalizeAsync(harness, client, CertificateSubmissionResult.Denied(4712, "Denied by Policy Module", unchecked((int)0x80094801)));
        Assert.Empty(harness.AdminEventSink.Written);

        using AcmeTestClient other = new(harness);
        await FinalizeAsync(
            harness,
            other,
            CertificateSubmissionResult.Denied(4713, "The requested certificate template is not supported by this CA.", unchecked((int)0x80094800)));

        AdminEvent denying = Assert.Single(harness.AdminEventSink.Of(AdminEvents.CertificationAuthorityDenyingRequests));
        Assert.Equal($"CertificationAuthorityDenyingRequests/{Ca}/AcmeWebServer/0x80094800", denying.Condition);
        Assert.Single(harness.AuditSink.Of(AuditEvents.CertificationAuthorityDenied), denied => denied.Field(AuditFieldNames.RequestId) == "4713");
    }

    [Fact]
    public async Task A_submission_the_Certification_Authority_holds_for_more_than_five_minutes_raises_6060_and_its_answer_clears_it()
    {
        using AcmeServerHarness harness = Harness();
        using AcmeTestClient client = new(harness);
        harness.CertificationAuthorityClient.WhileSubmitting = async _ =>
        {
            harness.Clock.Advance(TimeSpan.FromMinutes(5) + TimeSpan.FromSeconds(1));
            await harness.RunAllCyclesAsync(TestContext.Current.CancellationToken);
        };

        await FinalizeAsync(harness, client, answer: null);
        harness.CertificationAuthorityClient.WhileSubmitting = null;
        await harness.RunAllCyclesAsync(TestContext.Current.CancellationToken);

        AdminEvent hung = Assert.Single(harness.AdminEventSink.Of(AdminEvents.CertificationAuthorityCallHung));
        Assert.Equal("1", hung.Field(AdminFieldNames.HungCalls));
        Assert.EndsWith(@"\" + Ca, hung.Field(AdminFieldNames.CertificationAuthority), StringComparison.Ordinal);
        AdminEvent answered = Assert.Single(harness.AdminEventSink.Of(AdminEvents.CertificationAuthorityCallsAnswered));
        Assert.Equal(hung.Condition, answered.Condition);
        Assert.Equal("0", answered.Field(AdminFieldNames.CallsInFlight));
    }
}
