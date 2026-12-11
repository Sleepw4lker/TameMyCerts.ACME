using System.Net;
using TameMyCerts.Acme.Server.Auditing;
using TameMyCerts.Acme.Server.Tests.Harness;

namespace TameMyCerts.Acme.Server.Tests.Administration;

/// <summary>
/// An Admin Event cannot say that its own channel is unusable, so the Readiness Report does: the
/// <c>adminChannel</c> member is degraded while the channel is not registered or enabled, or while
/// the last Admin Event could not be written, and counts the writes that failed (ADR 0009).
/// </summary>
public sealed class AdminChannelReadinessTests
{
    private const string Remedy =
        " Conditions an administrator must act on are not reaching the channel; the User Guide chapter Admin Events says how to register and enable it.";

    private static AcmeServerHarness Harness()
    {
        AcmeServerHarness harness = new AcmeServerHarness()
            .WithCertificationAuthority("CONTOSO-ISSUING-CA", new CertificateTemplateSpec("AcmeWebServer"))
            .WithSetting("Acme:Database:SizeLimitBytes", "1000");
        harness.DatabaseSize.UsedBytes = 250;

        return harness;
    }

    [Fact]
    public async Task A_disabled_Admin_channel_degrades_the_report_and_says_so()
    {
        using AcmeServerHarness harness = Harness();
        harness.AuditChannelRegistration.AdminStatus = new AuditChannelRegistrationStatus(true, true, ChannelEnabled: false) { Channel = AuditChannel.AdminChannelName };
        await harness.RunAllCyclesAsync(TestContext.Current.CancellationToken);

        AcmeResponse ready = await AcmeTestClient.ReadinessAsync(harness, TestContext.Current.CancellationToken);

        Assert.Equal(HttpStatusCode.OK, ready.StatusCode);
        Assert.StartsWith("""{"status":"degraded",""", ready.Body, StringComparison.Ordinal);
        Assert.Contains(
            $$$""""adminChannel":{"status":"degraded","failedWrites":0,"detail":"The Admin channel is not usable: the channel TameMyCerts-ACME/Admin is disabled.{{{Remedy}}}"}"""",
            ready.Body,
            StringComparison.Ordinal);
    }

    [Fact]
    public async Task An_Admin_channel_whose_registration_cannot_be_read_is_degraded()
    {
        using AcmeServerHarness harness = Harness();
        harness.AuditChannelRegistration.AdminFailure = new InvalidOperationException("The RPC server is unavailable.");

        AcmeResponse ready = await AcmeTestClient.ReadinessAsync(harness, TestContext.Current.CancellationToken);

        Assert.Contains(
            $$$""""adminChannel":{"status":"degraded","failedWrites":0,"detail":"The Admin channel's registration could not be read: The RPC server is unavailable.{{{Remedy}}}"}"""",
            ready.Body,
            StringComparison.Ordinal);
    }

    [Fact]
    public async Task An_Admin_channel_disabled_and_failing_its_writes_says_both_one_sentence_after_the_other()
    {
        using AcmeServerHarness harness = Harness();
        harness.AuditChannelRegistration.AdminStatus = new AuditChannelRegistrationStatus(true, true, ChannelEnabled: false) { Channel = AuditChannel.AdminChannelName };
        harness.AdminEventSink.ThrowOnWrite = new InvalidOperationException("Nothing is listening to the provider TameMyCerts-ACME.");
        harness.CertificationAuthorityClient.ProbeFailure = new InvalidOperationException("The RPC server is unavailable.");
        await harness.RunDiscoveryCycleAsync(TestContext.Current.CancellationToken);
        await harness.RunBackgroundCycleAsync(TestContext.Current.CancellationToken);

        AcmeResponse ready = await AcmeTestClient.ReadinessAsync(harness, TestContext.Current.CancellationToken);

        Assert.Contains(
            $$$""""adminChannel":{"status":"degraded","failedWrites":2,"detail":"The Admin channel is not usable: the channel TameMyCerts-ACME/Admin is disabled. The last Admin Event could not be written: Admin Event 6003 CertificateTemplateUnreachable: Nothing is listening to the provider TameMyCerts-ACME.{{{Remedy}}}"}"""",
            ready.Body,
            StringComparison.Ordinal);
    }

    [Fact]
    public async Task A_failed_Admin_Event_write_degrades_until_the_next_write_succeeds_and_stays_counted()
    {
        using AcmeServerHarness harness = Harness();
        harness.AdminEventSink.ThrowOnWrite = new InvalidOperationException("Nothing is listening to the provider TameMyCerts-ACME.");
        harness.CertificationAuthorityClient.ProbeFailure = new InvalidOperationException("The RPC server is unavailable.");
        await harness.RunDiscoveryCycleAsync(TestContext.Current.CancellationToken);
        await harness.RunBackgroundCycleAsync(TestContext.Current.CancellationToken);

        AcmeResponse failed = await AcmeTestClient.ReadinessAsync(harness, TestContext.Current.CancellationToken);

        Assert.Contains(
            """"adminChannel":{"status":"degraded","failedWrites":2,"detail":"The last Admin Event could not be written: Admin Event 6003 CertificateTemplateUnreachable: Nothing is listening to the provider TameMyCerts-ACME."""",
            failed.Body,
            StringComparison.Ordinal);

        harness.AdminEventSink.ThrowOnWrite = null;
        await harness.RunBackgroundCycleAsync(TestContext.Current.CancellationToken);
        AcmeResponse written = await AcmeTestClient.ReadinessAsync(harness, TestContext.Current.CancellationToken);

        Assert.Contains(""""adminChannel":{"status":"healthy","failedWrites":2}"""", written.Body, StringComparison.Ordinal);
    }
}
