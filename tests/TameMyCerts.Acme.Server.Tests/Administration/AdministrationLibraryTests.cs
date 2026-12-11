using System.Buffers.Text;
using System.Net;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using TameMyCerts.Acme.Domain.Administration;
using TameMyCerts.Acme.Domain.Auditing;
using TameMyCerts.Acme.Server.Revocation;
using TameMyCerts.Acme.Server.Tests.Harness;

namespace TameMyCerts.Acme.Server.Tests.Administration;

/// <summary>
/// A host where the AD CS administration library, <c>certadm.dll</c>, cannot be loaded while
/// revocation is enabled starts and keeps serving, degraded, whether revocation was on at the start
/// or turned on by a reload (ADR 0015, ADR 0028): <c>revokeCert</c> is refused with
/// <c>revocationUnavailable</c>, the Readiness Report names the condition, and Admin Events 6393
/// and 6394 begin and end it (ADR 0009).
/// </summary>
public sealed class AdministrationLibraryTests
{
    private const string CertificationAuthority = "CONTOSO-ISSUING-CA";
    private const string DnsName = "www.example.test";
    private const string RevokeCertUrl = AcmeServerHarness.BaseUrl + "/acme/revoke-cert";
    private const string Switch = "Acme:Revocation:Enabled";
    private const string Failure = "The AD CS administration library (certadm.dll) could not be loaded on this host.";

    private const string DegradedMember =
        """"revocation":{"status":"degraded","enabled":true,"checkedAt":"2026-03-01T12:00:00Z","detail":"Revocation is enabled, but the AD CS administration library (certadm.dll, part of Windows Server) cannot be loaded on this host, so no certificate can be revoked: revokeCert is refused with revocationUnavailable, and a certificate the ACME Server rejects itself is left for revocation by hand. Run the ACME Server on Windows Server, or set Acme:Revocation:Enabled to false. Admin Event 6393 was written. It said: """"
        + Failure + "\"}";

    private const string UnavailableBody =
        """{"type":"https://docs.tamemycerts.com/acme-server/problems/revocationUnavailable","detail":"Revocation is unavailable on this ACME Server at the moment, so the certificate has not been revoked. Ask the PKI administrator to revoke it at the Certification Authority. An administrator of this ACME Server can see the cause in its Readiness Report and Diagnostic Log.","status":503}""";

    private static AcmeServerHarness Harness(bool revocationEnabled = true, bool libraryMissing = true)
    {
        AcmeServerHarness harness = new AcmeServerHarness()
            .WithCertificationAuthority(CertificationAuthority, new CertificateTemplateSpec("AcmeWebServer"))
            .WithSetting(Switch, revocationEnabled ? "true" : "false");

        if (libraryMissing)
        {
            harness.CertificationAuthorityClient.AdministrationUnavailable = new InvalidOperationException(Failure);
        }

        return harness;
    }

    private static string Payload(X509Certificate2 certificate) =>
        $$"""{"certificate":"{{Base64Url.EncodeToString(certificate.RawData)}}"}""";

    private static void AssertRaised(AcmeServerHarness harness)
    {
        AdminEvent raised = Assert.Single(harness.AdminEventSink.Of(AdminEvents.AdministrationLibraryNotLoaded));
        Assert.Equal(AdminEventLevel.Warning, raised.Level);
        Assert.Equal(Failure, raised.Field(AdminFieldNames.Reason));
        Assert.Equal(nameof(AdminEvents.AdministrationLibraryNotLoaded), raised.Field(AdminFieldNames.Condition));
    }

    private static int WarningLines(AcmeServerHarness harness) =>
        harness.Log.Entries.Count(entry =>
            entry.Category == typeof(AdministrationLibraryCheck).FullName
            && entry.Level == LogLevel.Warning
            && entry.Message.StartsWith("Revocation is enabled, but the AD CS administration library could not be loaded on this host", StringComparison.Ordinal)
            && entry.Exception is not null);

    [Fact]
    public async Task The_first_failure_of_an_episode_is_logged_at_Warning_and_the_repeats_are_not()
    {
        using AcmeServerHarness harness = Harness();
        using HttpClient client = harness.CreateClient();
        int afterStart = WarningLines(harness);

        harness.Clock.Advance(TimeSpan.FromSeconds(30));
        await harness.RunBackgroundCycleAsync(TestContext.Current.CancellationToken);

        Assert.Equal(1, afterStart);
        Assert.Equal(1, WarningLines(harness));
    }

    [Fact]
    public void Turning_revocation_off_ends_the_episode_so_the_next_failure_is_logged_again()
    {
        using AcmeServerHarness harness = Harness();
        using HttpClient client = harness.CreateClient();

        harness.ReloadConfiguration(Switch, "false");
        bool unavailableWhileOff = harness.Services.GetRequiredService<AdministrationLibraryCheck>().IsUnavailable;
        harness.ReloadConfiguration(Switch, "true");

        Assert.False(unavailableWhileOff);
        Assert.Equal(2, WarningLines(harness));
    }

    [Fact]
    public async Task A_library_that_loaded_is_checked_again_after_revocation_is_turned_off_and_on()
    {
        using AcmeServerHarness harness = Harness(libraryMissing: false);
        using HttpClient client = harness.CreateClient();
        AdministrationLibraryCheck check = harness.Services.GetRequiredService<AdministrationLibraryCheck>();

        harness.ReloadConfiguration(Switch, "false");
        harness.CertificationAuthorityClient.AdministrationUnavailable = new InvalidOperationException(Failure);
        harness.ReloadConfiguration(Switch, "true");
        bool dueAfterTheFailure = check.IsDue;
        int verificationsBefore = harness.CertificationAuthorityClient.AdministrationVerifications;
        harness.CertificationAuthorityClient.AdministrationUnavailable = null;
        harness.Clock.Advance(TimeSpan.FromSeconds(30));
        await harness.RunBackgroundCycleAsync(TestContext.Current.CancellationToken);

        AssertRaised(harness);
        Assert.True(dueAfterTheFailure);
        Assert.Equal(verificationsBefore + 1, harness.CertificationAuthorityClient.AdministrationVerifications);
        AdminEvent cleared = Assert.Single(harness.AdminEventSink.Of(AdminEvents.AdministrationLibraryNotLoadedCleared));
        Assert.Equal(AdministrationLibraryCheck.Resolutions.Loaded, cleared.Field(AdminFieldNames.Resolution));
    }

    [Fact]
    public async Task A_start_with_revocation_on_and_the_library_missing_comes_up_degraded()
    {
        using AcmeServerHarness harness = Harness();

        using HttpClient client = harness.CreateClient();
        await harness.RunAllCyclesAsync(TestContext.Current.CancellationToken);
        AcmeResponse ready = await AcmeTestClient.ReadinessAsync(harness, TestContext.Current.CancellationToken);

        Assert.Empty(harness.AdminEventSink.Of(AdminEvents.ServiceStartRefused));
        AssertRaised(harness);
        Assert.Equal(HttpStatusCode.OK, ready.StatusCode);
        Assert.StartsWith("""{"status":"degraded",""", ready.Body);
        Assert.Contains(DegradedMember, ready.Body.Replace("\\u0027", "'"));
    }

    [Fact]
    public async Task A_reload_that_turns_revocation_on_with_the_library_missing_degrades_the_same_way()
    {
        using AcmeServerHarness harness = Harness(revocationEnabled: false);
        using HttpClient client = harness.CreateClient();
        AcmeResponse before = await AcmeTestClient.ReadinessAsync(harness, TestContext.Current.CancellationToken);

        harness.ReloadConfiguration(Switch, "true");
        AcmeResponse after = await AcmeTestClient.ReadinessAsync(harness, TestContext.Current.CancellationToken);

        Assert.Contains(""""revocation":{"status":"healthy","enabled":false}"""", before.Body);
        AssertRaised(harness);
        Assert.Contains(DegradedMember, after.Body.Replace("\\u0027", "'"));
    }

    [Fact]
    public async Task A_reload_whose_check_has_not_ended_is_reported_as_not_checked_yet()
    {
        using AcmeServerHarness harness = Harness(revocationEnabled: false);
        using HttpClient client = harness.CreateClient();
        AdministrationLibraryCheck check = harness.Services.GetRequiredService<AdministrationLibraryCheck>();
        TaskCompletionSource loading = new(TaskCreationOptions.RunContinuationsAsynchronously);
        harness.CertificationAuthorityClient.WhileVerifyingAdministration = () => loading.Task;

        harness.ReloadConfiguration(Switch, "true");
        AcmeResponse during = await AcmeTestClient.ReadinessAsync(harness, TestContext.Current.CancellationToken);
        int verificationsWhileHeld = harness.CertificationAuthorityClient.AdministrationVerifications;

        // A check requested now waits behind the held one, so it ends only once nothing is left
        // running or waiting: the test ends with the check idle.
        Task idle = check.CheckAsync(TestContext.Current.CancellationToken);
        harness.CertificationAuthorityClient.WhileVerifyingAdministration = null;
        loading.SetResult();
        await idle;

        Assert.Contains(
            """"revocation":{"status":"degraded","enabled":true,"detail":"Whether this host can revoke has not been checked yet; the start and every reload of the revocation settings check it."}"""",
            during.Body);
        Assert.Equal(1, verificationsWhileHeld);
    }

    [Fact]
    public async Task Reloads_that_arrive_while_a_check_is_held_lead_to_one_further_check()
    {
        using AcmeServerHarness harness = Harness(revocationEnabled: false);
        using HttpClient client = harness.CreateClient();
        AdministrationLibraryCheck check = harness.Services.GetRequiredService<AdministrationLibraryCheck>();
        TaskCompletionSource loading = new(TaskCreationOptions.RunContinuationsAsynchronously);
        harness.CertificationAuthorityClient.WhileVerifyingAdministration = () => loading.Task;
        harness.ReloadConfiguration(Switch, "true");

        harness.ReloadConfiguration(Switch, "true");
        harness.ReloadConfiguration(Switch, "true");
        harness.ReloadConfiguration(Switch, "true");
        Task joined = check.CheckAsync(TestContext.Current.CancellationToken);
        int verificationsWhileHeld = harness.CertificationAuthorityClient.AdministrationVerifications;
        harness.CertificationAuthorityClient.WhileVerifyingAdministration = null;
        loading.SetResult();
        await joined;

        Assert.Equal(1, verificationsWhileHeld);
        Assert.Equal(2, harness.CertificationAuthorityClient.AdministrationVerifications);
    }

    [Fact]
    public async Task The_library_coming_back_clears_the_condition_at_the_next_background_cycle()
    {
        using AcmeServerHarness harness = Harness();
        using HttpClient client = harness.CreateClient();
        AssertRaised(harness);

        harness.CertificationAuthorityClient.AdministrationUnavailable = null;
        harness.Clock.Advance(TimeSpan.FromSeconds(30));
        await harness.RunBackgroundCycleAsync(TestContext.Current.CancellationToken);
        AcmeResponse ready = await AcmeTestClient.ReadinessAsync(harness, TestContext.Current.CancellationToken);

        AdminEvent cleared = Assert.Single(harness.AdminEventSink.Of(AdminEvents.AdministrationLibraryNotLoadedCleared));
        Assert.Equal(AdminEventLevel.Information, cleared.Level);
        Assert.Equal(AdministrationLibraryCheck.Resolutions.Loaded, cleared.Field(AdminFieldNames.Resolution));
        Assert.Equal(nameof(AdminEvents.AdministrationLibraryNotLoaded), cleared.Field(AdminFieldNames.Condition));
        Assert.Contains(""""revocation":{"status":"healthy","enabled":true,"checkedAt":"2026-03-01T12:00:30Z"}"""", ready.Body);
    }

    [Fact]
    public async Task Turning_revocation_off_clears_the_condition_without_claiming_the_library_loaded()
    {
        using AcmeServerHarness harness = Harness();
        using HttpClient client = harness.CreateClient();

        harness.ReloadConfiguration(Switch, "false");
        AcmeResponse ready = await AcmeTestClient.ReadinessAsync(harness, TestContext.Current.CancellationToken);

        AdminEvent cleared = Assert.Single(harness.AdminEventSink.Of(AdminEvents.AdministrationLibraryNotLoadedCleared));
        Assert.Equal(AdministrationLibraryCheck.Resolutions.RevocationDisabled, cleared.Field(AdminFieldNames.Resolution));
        Assert.Contains(""""revocation":{"status":"healthy","enabled":false}"""", ready.Body);
    }

    [Fact]
    public async Task The_condition_is_raised_again_at_the_background_cycle_while_the_library_stays_missing()
    {
        // The flood control writes the condition once while it lasts; the measurement that raises it
        // again each cycle is what lets the flood control repeat it a day later (ADR 0009).
        using AcmeServerHarness harness = Harness();
        using HttpClient client = harness.CreateClient();

        harness.Clock.Advance(TimeSpan.FromHours(24));
        await harness.RunBackgroundCycleAsync(TestContext.Current.CancellationToken);

        Assert.Equal(2, harness.AdminEventSink.Of(AdminEvents.AdministrationLibraryNotLoaded).Count);
        Assert.Empty(harness.AdminEventSink.Of(AdminEvents.AdministrationLibraryNotLoadedCleared));
    }

    [Fact]
    public async Task A_library_that_loaded_is_not_loaded_again_by_every_background_cycle()
    {
        using AcmeServerHarness harness = Harness(libraryMissing: false);
        using HttpClient client = harness.CreateClient();

        await harness.RunBackgroundCycleAsync(TestContext.Current.CancellationToken);
        AcmeResponse ready = await AcmeTestClient.ReadinessAsync(harness, TestContext.Current.CancellationToken);

        Assert.Equal(1, harness.CertificationAuthorityClient.AdministrationVerifications);
        Assert.Contains(""""revocation":{"status":"healthy","enabled":true,"checkedAt":"2026-03-01T12:00:00Z"}"""", ready.Body);
        Assert.Empty(harness.AdminEventSink.Of(AdminEvents.AdministrationLibraryNotLoaded));
    }

    [Fact]
    public async Task With_revocation_off_the_library_is_never_loaded()
    {
        using AcmeServerHarness harness = Harness(revocationEnabled: false);
        using HttpClient client = harness.CreateClient();

        await harness.RunAllCyclesAsync(TestContext.Current.CancellationToken);

        Assert.Equal(0, harness.CertificationAuthorityClient.AdministrationVerifications);
        Assert.Empty(harness.AdminEventSink.Of(AdminEvents.AdministrationLibraryNotLoaded));
    }

    [Fact]
    public async Task RevokeCert_is_answered_revocationUnavailable_while_the_library_is_missing_and_nothing_reaches_the_Certification_Authority()
    {
        using AcmeServerHarness harness = Harness();
        using AcmeTestClient client = new(harness);
        using ECDsa key = CertificateSigningRequests.NewKey();
        X509Certificate2 certificate = await client.ObtainCertificateAsync(harness, key, TestContext.Current.CancellationToken, DnsName);

        AcmeResponse refused = await client.PostAsync(RevokeCertUrl, Payload(certificate), TestContext.Current.CancellationToken);

        Assert.Equal(HttpStatusCode.ServiceUnavailable, refused.StatusCode);
        Assert.Equal("application/problem+json", refused.ContentType);
        Assert.Equal(UnavailableBody, refused.Body);
        Assert.Null(refused.Header("Retry-After"));
        Assert.Empty(harness.CertificationAuthorityClient.Revocations);
        Assert.Empty(harness.AuditSink.Of(AuditEvents.CertificationAuthorityRevocationFailed));
    }

    [Fact]
    public async Task RevokeCert_revokes_again_once_the_library_has_come_back()
    {
        using AcmeServerHarness harness = Harness();
        using AcmeTestClient client = new(harness);
        using ECDsa key = CertificateSigningRequests.NewKey();
        X509Certificate2 certificate = await client.ObtainCertificateAsync(harness, key, TestContext.Current.CancellationToken, DnsName);

        harness.CertificationAuthorityClient.AdministrationUnavailable = null;
        await harness.RunBackgroundCycleAsync(TestContext.Current.CancellationToken);
        AcmeResponse revoked = await client.PostAsync(RevokeCertUrl, Payload(certificate), TestContext.Current.CancellationToken);

        Assert.Equal(HttpStatusCode.OK, revoked.StatusCode);
        Assert.Single(harness.CertificationAuthorityClient.Revocations);
    }

    [Fact]
    public async Task The_administration_interface_is_not_probed_while_the_library_is_missing()
    {
        // Without the library no administration object can be made, and the probe's failure would
        // send an administrator to TCP 445 for every Certification Authority; the condition is the
        // host's, and is reported once.
        using AcmeServerHarness harness = Harness();
        using HttpClient client = harness.CreateClient();

        await harness.RunAllCyclesAsync(TestContext.Current.CancellationToken);
        AcmeResponse ready = await AcmeTestClient.ReadinessAsync(harness, TestContext.Current.CancellationToken);

        Assert.Empty(harness.CertificationAuthorityClient.AdministrationProbes);
        Assert.Contains("""{"name":"CONTOSO-ISSUING-CA","status":"healthy","probedAt":"2026-03-01T12:00:00Z"}""", ready.Body);
    }

    [Fact]
    public async Task A_host_stopped_before_the_check_started_has_no_subscription_to_end()
    {
        // The host stops every hosted service when a start fails, those that never started included.
        using AcmeServerHarness harness = Harness(libraryMissing: false);
        AdministrationLibraryCheckHostedService service = new(
            harness.Services.GetRequiredService<AdministrationLibraryCheck>(),
            harness.Services.GetRequiredService<IOptionsMonitor<RevocationOptions>>());

        await service.StopAsync(TestContext.Current.CancellationToken);

        Assert.Equal(1, harness.CertificationAuthorityClient.AdministrationVerifications);
    }

    [Fact]
    public async Task A_stopped_service_no_longer_checks_when_the_revocation_settings_change()
    {
        using AcmeServerHarness harness = Harness(libraryMissing: false);
        using HttpClient client = harness.CreateClient();
        AdministrationLibraryCheckHostedService service = harness.Services.GetServices<IHostedService>()
            .OfType<AdministrationLibraryCheckHostedService>().Single();
        harness.ReloadConfiguration(Switch, "false");
        harness.ReloadConfiguration(Switch, "true");
        int whileListening = harness.CertificationAuthorityClient.AdministrationVerifications;

        await service.StopAsync(TestContext.Current.CancellationToken);
        harness.ReloadConfiguration(Switch, "false");
        harness.ReloadConfiguration(Switch, "true");

        Assert.True(whileListening > 1);
        Assert.Equal(whileListening, harness.CertificationAuthorityClient.AdministrationVerifications);
    }
}
