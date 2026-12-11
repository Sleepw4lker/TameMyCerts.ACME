using System.Net;
using System.Security.Cryptography;
using TameMyCerts.Acme.Domain.Administration;
using TameMyCerts.Acme.Domain.Issuance;
using TameMyCerts.Acme.Server.Health;
using TameMyCerts.Acme.Server.Issuance;
using TameMyCerts.Acme.Server.Tests.Harness;

namespace TameMyCerts.Acme.Server.Tests.Health;

/// <summary>
/// The Request Agent Certificates are the one part of the ACME Server that stops working on a date,
/// and the one an autoenrolled renewal can quietly disarm. The background cycle writes what an
/// administrator must do about them to the Admin channel, Admin Events 6520 to 6528 (ADR 0009,
/// ADR 0042), without anyone asking the Readiness Endpoint.
/// </summary>
public sealed class RequestAgentCertificateAdminEventTests
{
    private const string Template = "CONTOSO-ISSUING-CA/AcmeWebServer";

    /// <summary>Past the five-minute discovery refresh interval, so that the next discovery cycle reads the store again.</summary>
    private static readonly TimeSpan s_refresh = TimeSpan.FromMinutes(5);

    private static AcmeServerHarness Harness(int signatureCount = 1) =>
        new AcmeServerHarness().WithCertificationAuthority(
            "CONTOSO-ISSUING-CA",
            new CertificateTemplateSpec("AcmeWebServer") { RequestAgentSignatureCount = signatureCount });

    /// <summary>A Request Agent Certificate in the store, valid from an hour ago until the given moment.</summary>
    private static void Add(AcmeServerHarness harness, string thumbprint, DateTime notAfter, bool privateKeyAccessible = true)
    {
        DateTime now = harness.Clock.GetUtcNow().UtcDateTime;

        harness.RequestAgentCertificates.Candidates.Add(new RequestAgentCertificate(
            thumbprint,
            now.AddHours(-1),
            notAfter,
            new HashSet<string>([RequestAgentCertificateSelection.CertificateRequestAgentPolicy], StringComparer.Ordinal),
            new HashSet<string>(StringComparer.Ordinal),
            PermitsDigitalSignature: true,
            privateKeyAccessible));
    }

    /// <summary>
    /// The Admin Events about Request Agent Certificates: a template that stops being served writes
    /// events of its own (6110, 6106), which are not what these tests are about.
    /// </summary>
    private static List<AdminEvent> RequestAgentEvents(AcmeServerHarness harness) =>
        [.. harness.AdminEventSink.Written.Where(adminEvent => adminEvent.Id is >= 6520 and <= 6528)];

    private static async Task RefreshThenMeasureAsync(AcmeServerHarness harness)
    {
        harness.Clock.Advance(s_refresh);
        await harness.RunDiscoveryCycleAsync(TestContext.Current.CancellationToken);
        await harness.RunBackgroundCycleAsync(TestContext.Current.CancellationToken);
    }

    [Fact]
    public async Task A_certificate_in_use_inside_the_warning_window_is_a_Warning_an_Error_once_expired_and_clears_once_replaced()
    {
        using AcmeServerHarness harness = Harness();
        DateTime now = harness.Clock.GetUtcNow().UtcDateTime;
        Add(harness, "AGENTTHUMB", now.AddDays(3));

        await harness.RunAllCyclesAsync(TestContext.Current.CancellationToken);

        AdminEvent expiring = Assert.Single(RequestAgentEvents(harness));
        Assert.Equal(AdminEvents.RequestAgentCertificateExpiring.Id, expiring.Id);
        Assert.Equal(RequestAgentCertificateWorkUnit.ExpiryCondition + "AGENTTHUMB", expiring.Condition);
        Assert.Equal("2026-02-18T12:00:00Z", expiring.Field(AdminFieldNames.Since));
        Assert.Equal("AGENTTHUMB", expiring.Field(AdminFieldNames.RequestAgentCertificateThumbprint));
        Assert.Equal("2026-03-04T12:00:00Z", expiring.Field(AdminFieldNames.NotAfter));
        Assert.Equal(Template, expiring.Field(AdminFieldNames.PublishedTemplates));

        // Expired, and the next refresh finds nothing else to sign with: the template is no longer served.
        harness.Clock.Advance(TimeSpan.FromDays(3));
        await RefreshThenMeasureAsync(harness);

        AdminEvent expired = RequestAgentEvents(harness)[^1];
        Assert.Equal(AdminEvents.RequestAgentCertificateExpired.Id, expired.Id);
        Assert.Equal(expiring.Condition, expired.Condition);
        Assert.Equal(Template, expired.Field(AdminFieldNames.PublishedTemplates));

        Add(harness, "RENEWED", now.AddYears(1));
        await RefreshThenMeasureAsync(harness);

        AdminEvent cleared = RequestAgentEvents(harness)[^1];
        Assert.Equal(AdminEvents.RequestAgentCertificateExpiryCleared.Id, cleared.Id);
        Assert.Equal("AGENTTHUMB", cleared.Field(AdminFieldNames.RequestAgentCertificateThumbprint));
        Assert.Equal("2026-02-18T12:00:00Z", cleared.Field(AdminFieldNames.Since));
        Assert.Equal(3, RequestAgentEvents(harness).Count);
    }

    [Fact]
    public async Task A_certificate_that_expires_between_two_refreshes_is_an_Error_at_once()
    {
        using AcmeServerHarness harness = Harness();
        Add(harness, "AGENTTHUMB", harness.Clock.GetUtcNow().UtcDateTime.AddMinutes(1));

        await harness.RunAllCyclesAsync(TestContext.Current.CancellationToken);
        harness.Clock.Advance(TimeSpan.FromMinutes(2));
        await harness.RunBackgroundCycleAsync(TestContext.Current.CancellationToken);

        Assert.Equal(
            [AdminEvents.RequestAgentCertificateExpiring.Id, AdminEvents.RequestAgentCertificateExpired.Id],
            RequestAgentEvents(harness).Select(adminEvent => adminEvent.Id));
    }

    [Fact]
    public async Task A_certificate_replaced_before_it_expires_clears_with_the_measurement_after_the_refresh()
    {
        using AcmeServerHarness harness = Harness();
        DateTime now = harness.Clock.GetUtcNow().UtcDateTime;
        Add(harness, "AGENTTHUMB", now.AddDays(3));
        await harness.RunAllCyclesAsync(TestContext.Current.CancellationToken);

        // Measured again inside the window, nothing new is written.
        await harness.RunBackgroundCycleAsync(TestContext.Current.CancellationToken);
        Assert.Single(RequestAgentEvents(harness));

        Add(harness, "RENEWED", now.AddYears(1));
        await RefreshThenMeasureAsync(harness);

        AdminEvent cleared = RequestAgentEvents(harness)[^1];
        Assert.Equal(AdminEvents.RequestAgentCertificateExpiryCleared.Id, cleared.Id);
        Assert.Equal("AGENTTHUMB", cleared.Field(AdminFieldNames.RequestAgentCertificateThumbprint));
        Assert.Equal(2, RequestAgentEvents(harness).Count);
    }

    [Fact]
    public async Task A_template_that_no_longer_demands_a_signature_waits_on_no_expired_certificate()
    {
        using AcmeServerHarness harness = Harness();
        Add(harness, "AGENTTHUMB", harness.Clock.GetUtcNow().UtcDateTime.AddDays(3));
        await harness.RunAllCyclesAsync(TestContext.Current.CancellationToken);

        harness.Clock.Advance(TimeSpan.FromDays(3));
        harness.ActiveDirectory.Replace(new CertificateTemplateSpec("AcmeWebServer"));
        await RefreshThenMeasureAsync(harness);

        Assert.Equal(AdminEvents.RequestAgentCertificateExpiryCleared.Id, RequestAgentEvents(harness)[^1].Id);
    }

    [Fact]
    public async Task An_expired_certificate_is_still_awaited_while_one_template_it_signed_for_has_nothing_else_to_sign_with()
    {
        using AcmeServerHarness harness = new AcmeServerHarness().WithCertificationAuthority(
            "CONTOSO-ISSUING-CA",
            new CertificateTemplateSpec("AcmeWebServer") { RequestAgentSignatureCount = 1 },
            new CertificateTemplateSpec("AcmeMailServer") { RequestAgentSignatureCount = 1 });
        Add(harness, "AGENTTHUMB", harness.Clock.GetUtcNow().UtcDateTime.AddDays(3));
        await harness.RunAllCyclesAsync(TestContext.Current.CancellationToken);

        AdminEvent expiring = Assert.Single(RequestAgentEvents(harness));
        Assert.Equal("CONTOSO-ISSUING-CA/AcmeWebServer; CONTOSO-ISSUING-CA/AcmeMailServer", expiring.Field(AdminFieldNames.PublishedTemplates));

        // Expired: one template stops demanding a signature, and the other still waits on a replacement.
        harness.Clock.Advance(TimeSpan.FromDays(3));
        harness.ActiveDirectory.Replace(new CertificateTemplateSpec("AcmeMailServer"));
        await RefreshThenMeasureAsync(harness);

        AdminEvent expired = RequestAgentEvents(harness)[^1];
        Assert.Equal(AdminEvents.RequestAgentCertificateExpired.Id, expired.Id);
        Assert.Equal(expiring.Field(AdminFieldNames.PublishedTemplates), expired.Field(AdminFieldNames.PublishedTemplates));
    }

    [Fact]
    public async Task A_certificate_exactly_the_warning_period_from_its_expiry_is_a_Warning_from_then()
    {
        using AcmeServerHarness harness = Harness();
        Add(harness, "AGENTTHUMB", harness.Clock.GetUtcNow().UtcDateTime + new HealthOptions().RequestAgentCertificateExpiryWarning);

        await harness.RunAllCyclesAsync(TestContext.Current.CancellationToken);

        AdminEvent expiring = Assert.Single(RequestAgentEvents(harness));
        Assert.Equal(AdminEvents.RequestAgentCertificateExpiring.Id, expiring.Id);
        Assert.Equal("2026-03-01T12:00:00Z", expiring.Field(AdminFieldNames.Since));
    }

    [Fact]
    public async Task A_certificate_still_selected_at_the_moment_it_expires_is_an_Error_from_that_moment()
    {
        using AcmeServerHarness harness = Harness();
        Add(harness, "AGENTTHUMB", harness.Clock.GetUtcNow().UtcDateTime.AddMinutes(1));
        await harness.RunAllCyclesAsync(TestContext.Current.CancellationToken);

        harness.Clock.Advance(TimeSpan.FromMinutes(1));
        await harness.RunBackgroundCycleAsync(TestContext.Current.CancellationToken);

        Assert.Equal(
            [AdminEvents.RequestAgentCertificateExpiring.Id, AdminEvents.RequestAgentCertificateExpired.Id],
            RequestAgentEvents(harness).Select(adminEvent => adminEvent.Id));
    }

    [Fact]
    public async Task A_certificate_gone_from_the_store_at_the_moment_it_expires_is_still_awaited_as_expired()
    {
        using AcmeServerHarness harness = Harness();
        Add(harness, "AGENTTHUMB", harness.Clock.GetUtcNow().UtcDateTime + s_refresh);
        await harness.RunAllCyclesAsync(TestContext.Current.CancellationToken);

        // The next refresh, at the very moment it expires, finds nothing to sign with.
        harness.RequestAgentCertificates.Candidates.Clear();
        await RefreshThenMeasureAsync(harness);

        Assert.Equal(
            [AdminEvents.RequestAgentCertificateExpiring.Id, AdminEvents.RequestAgentCertificateExpired.Id],
            RequestAgentEvents(harness).Select(adminEvent => adminEvent.Id));
    }

    [Fact]
    public async Task A_newer_certificate_passed_over_for_its_unreadable_key_is_an_Error_until_its_key_can_be_read()
    {
        using AcmeServerHarness harness = Harness();
        DateTime now = harness.Clock.GetUtcNow().UtcDateTime;
        Add(harness, "OLDTHUMB", now.AddDays(60));
        Add(harness, "NEWTHUMB", now.AddYears(1), privateKeyAccessible: false);

        await harness.RunAllCyclesAsync(TestContext.Current.CancellationToken);
        await harness.RunBackgroundCycleAsync(TestContext.Current.CancellationToken);

        AdminEvent unreadable = Assert.Single(RequestAgentEvents(harness));
        Assert.Equal(AdminEvents.RequestAgentCertificateKeyUnreadable.Id, unreadable.Id);
        Assert.Equal(RequestAgentCertificateWorkUnit.KeyUnreadableCondition + "NEWTHUMB", unreadable.Condition);
        Assert.Equal("NEWTHUMB", unreadable.Field(AdminFieldNames.RequestAgentCertificateThumbprint));
        Assert.Equal("OLDTHUMB", unreadable.Field(AdminFieldNames.InUseCertificateThumbprint));
        Assert.Equal("2026-03-01T12:00:00Z", unreadable.Field(AdminFieldNames.Since));

        harness.RequestAgentCertificates.Candidates.RemoveAll(candidate => candidate.Thumbprint == "NEWTHUMB");
        Add(harness, "NEWTHUMB", now.AddYears(1));
        await RefreshThenMeasureAsync(harness);

        AdminEvent readable = RequestAgentEvents(harness)[^1];
        Assert.Equal(AdminEvents.RequestAgentCertificateKeyReadable.Id, readable.Id);
        Assert.Equal("NEWTHUMB", readable.Field(AdminFieldNames.RequestAgentCertificateThumbprint));
        Assert.Equal(2, RequestAgentEvents(harness).Count);
    }

    [Fact]
    public async Task An_unreadable_key_with_no_certificate_signing_is_not_reported_as_passed_over()
    {
        // Nothing signs, so the template is not served at all, which Audit Event 4001 and the
        // Readiness Report's discovery member say; no certificate is being passed over for another.
        using AcmeServerHarness harness = Harness();
        Add(harness, "NEWTHUMB", harness.Clock.GetUtcNow().UtcDateTime.AddYears(1), privateKeyAccessible: false);

        (await harness.RunAllCyclesAsync(TestContext.Current.CancellationToken)).AssertSucceeded();

        Assert.Empty(RequestAgentEvents(harness));
    }

    [Fact]
    public async Task A_store_that_cannot_be_read_while_a_template_requires_a_signature_is_an_Error_until_it_can()
    {
        using AcmeServerHarness harness = Harness();
        harness.RequestAgentCertificates.ReadFailure = new CryptographicException("Access is denied.");

        await harness.RunAllCyclesAsync(TestContext.Current.CancellationToken);

        AdminEvent unreadable = Assert.Single(RequestAgentEvents(harness));
        Assert.Equal(AdminEvents.RequestAgentCertificateStoreUnreadable.Id, unreadable.Id);
        Assert.Equal(RequestAgentCertificateWorkUnit.StoreCondition, unreadable.Condition);
        Assert.Equal("Access is denied.", unreadable.Field(AdminFieldNames.Reason));

        harness.RequestAgentCertificates.ReadFailure = null;
        Add(harness, "AGENTTHUMB", harness.Clock.GetUtcNow().UtcDateTime.AddYears(1));
        await RefreshThenMeasureAsync(harness);

        Assert.Equal(AdminEvents.RequestAgentCertificateStoreReadable.Id, RequestAgentEvents(harness)[^1].Id);
        Assert.Equal(2, RequestAgentEvents(harness).Count);
    }

    [Fact]
    public async Task A_store_that_cannot_be_read_is_no_condition_while_no_template_requires_a_signature()
    {
        using AcmeServerHarness harness = Harness(signatureCount: 0);
        harness.RequestAgentCertificates.ReadFailure = new CryptographicException("Access is denied.");

        (await harness.RunAllCyclesAsync(TestContext.Current.CancellationToken)).AssertSucceeded();

        Assert.Empty(RequestAgentEvents(harness));
    }

    [Fact]
    public async Task A_certificate_that_cannot_sign_at_finalize_is_an_Error_until_it_signs_again()
    {
        using AcmeServerHarness harness = Harness();
        harness.RequestAgentCertificates.Add("AGENTTHUMB", harness.Clock.GetUtcNow().UtcDateTime);
        harness.RequestAgentCertificates.SignFailure = new InvalidOperationException("The certificate is no longer in the store.");
        using AcmeTestClient client = new(harness);
        await client.RegisterAsync(TestContext.Current.CancellationToken);
        AcmeResponse order = await client.MakeReadyAsync(harness, TestContext.Current.CancellationToken, ("dns", "www.example.test"));
        using ECDsa key = CertificateSigningRequests.NewKey();
        byte[] csr = CertificateSigningRequests.WithoutSubject(key, "www.example.test");

        AcmeResponse refused = await client.FinalizeAsync(order, csr, TestContext.Current.CancellationToken);

        Assert.Equal(HttpStatusCode.ServiceUnavailable, refused.StatusCode);
        AdminEvent failing = Assert.Single(RequestAgentEvents(harness));
        Assert.Equal(AdminEvents.RequestAgentSigningFailing.Id, failing.Id);
        Assert.Equal(RequestAgentSigningConditions.Condition + "AGENTTHUMB", failing.Condition);
        Assert.Equal("AGENTTHUMB", failing.Field(AdminFieldNames.RequestAgentCertificateThumbprint));
        Assert.Equal("The certificate is no longer in the store.", failing.Field(AdminFieldNames.Reason));
        Assert.NotEqual("-", failing.Field(AdminFieldNames.CorrelationId));

        harness.RequestAgentCertificates.SignFailure = null;
        AcmeResponse finalized = await client.FinalizeAsync(order, csr, TestContext.Current.CancellationToken);

        Assert.Equal(HttpStatusCode.OK, finalized.StatusCode);
        AdminEvent succeeded = RequestAgentEvents(harness)[^1];
        Assert.Equal(AdminEvents.RequestAgentSigningSucceeded.Id, succeeded.Id);
        Assert.Equal(failing.Field(AdminFieldNames.Since), succeeded.Field(AdminFieldNames.Since));
        Assert.Equal(2, RequestAgentEvents(harness).Count);
    }

    [Fact]
    public async Task A_certificate_that_could_not_sign_clears_once_discovery_selects_a_replacement()
    {
        // Autoenrollment renewed the certificate and archived the old one: the old one never signs
        // again, so its condition clears once discovery selects it for no template any more.
        using AcmeServerHarness harness = Harness();
        AdminEvent failing = await FailToSignAsync(harness, "OLDTHUMB");

        harness.RequestAgentCertificates.Candidates.Clear();
        harness.RequestAgentCertificates.Add("NEWTHUMB", harness.Clock.GetUtcNow().UtcDateTime);
        await RefreshThenMeasureAsync(harness);

        AdminEvent cleared = RequestAgentEvents(harness)[^1];
        Assert.Equal(AdminEvents.RequestAgentSigningSucceeded.Id, cleared.Id);
        Assert.Equal(failing.Condition, cleared.Condition);
        Assert.Equal("OLDTHUMB", cleared.Field(AdminFieldNames.RequestAgentCertificateThumbprint));
        Assert.Equal(failing.Field(AdminFieldNames.Since), cleared.Field(AdminFieldNames.Since));
        Assert.Equal(2, RequestAgentEvents(harness).Count);

        // Cleared once: the next measurement finds nothing left to clear.
        await harness.RunBackgroundCycleAsync(TestContext.Current.CancellationToken);
        Assert.Equal(2, RequestAgentEvents(harness).Count);
    }

    [Fact]
    public async Task A_certificate_that_could_not_sign_and_is_still_selected_stays_raised()
    {
        using AcmeServerHarness harness = Harness();
        AdminEvent failing = await FailToSignAsync(harness, "AGENTTHUMB");

        await RefreshThenMeasureAsync(harness);

        Assert.Equal([failing.Id], RequestAgentEvents(harness).Select(adminEvent => adminEvent.Id));
    }

    [Fact]
    public async Task A_certificate_that_could_not_sign_and_is_never_asked_again_is_written_again_after_a_day()
    {
        // No finalize signs with it again, so nothing raises the condition anew: the flood control
        // repeats it from the background cycle.
        using AcmeServerHarness harness = Harness();
        AdminEvent failing = await FailToSignAsync(harness, "AGENTTHUMB");

        harness.Clock.Advance(AdminEventFloodControl.RepeatInterval);
        await harness.RunBackgroundCycleAsync(TestContext.Current.CancellationToken);

        AdminEvent[] written = [.. harness.AdminEventSink.Of(AdminEvents.RequestAgentSigningFailing)];
        Assert.Equal(2, written.Length);
        Assert.Equal(failing.Fields, written[1].Fields);
    }

    /// <summary>Finalizes an Order whose signature with the given certificate fails, and returns the 6527 it wrote.</summary>
    private static async Task<AdminEvent> FailToSignAsync(AcmeServerHarness harness, string thumbprint)
    {
        harness.RequestAgentCertificates.Add(thumbprint, harness.Clock.GetUtcNow().UtcDateTime);
        harness.RequestAgentCertificates.SignFailure = new InvalidOperationException("The certificate is no longer in the store.");
        using AcmeTestClient client = new(harness);
        await client.RegisterAsync(TestContext.Current.CancellationToken);
        AcmeResponse order = await client.MakeReadyAsync(harness, TestContext.Current.CancellationToken, ("dns", "www.example.test"));
        using ECDsa key = CertificateSigningRequests.NewKey();

        AcmeResponse refused = await client.FinalizeAsync(
            order,
            CertificateSigningRequests.WithoutSubject(key, "www.example.test"),
            TestContext.Current.CancellationToken);

        Assert.Equal(HttpStatusCode.ServiceUnavailable, refused.StatusCode);
        harness.RequestAgentCertificates.SignFailure = null;
        AdminEvent failing = Assert.Single(RequestAgentEvents(harness));
        Assert.Equal(AdminEvents.RequestAgentSigningFailing.Id, failing.Id);

        return failing;
    }
}
