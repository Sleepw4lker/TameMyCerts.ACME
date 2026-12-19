using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using TameMyCerts.Acme.Domain.Administration;
using TameMyCerts.Acme.Domain.BackgroundWork;
using TameMyCerts.Acme.Domain.Directory;
using TameMyCerts.Acme.Domain.Issuance;
using TameMyCerts.Acme.Domain.Tests.Fakes;
using TameMyCerts.Acme.Persistence;
using TameMyCerts.Acme.Server.Administration;
using TameMyCerts.Acme.Server.Tests.Fakes;
using TameMyCerts.Acme.Server.Tests.Harness;

namespace TameMyCerts.Acme.Server.Tests.Administration;

/// <summary>
/// The conditions of Active Directory, the Certification Authorities and their Certificate Templates
/// are Admin Events: written when they begin, once however many cycles find them, and when they
/// clear (ADR 0009). Measured each background cycle from what discovery and the probes know.
/// </summary>
public sealed class DiscoveryConditionsTests
{
    private const string CertificationAuthorityName = "CONTOSO-ISSUING-CA";

    private static AcmeServerHarness Harness(params CertificateTemplateSpec[] templates) =>
        new AcmeServerHarness().WithCertificationAuthority(
            CertificationAuthorityName,
            templates.Length is 0 ? [new CertificateTemplateSpec("AcmeWebServer")] : templates);

    /// <summary>
    /// Lets the clock run on, then refreshes and probes and measures the conditions, as a deployment's
    /// cycles do. The report carries both cycles' outcomes; a test that injects a failure leaves it.
    /// </summary>
    private static async Task<BackgroundCycleReport> MeasureAsync(AcmeServerHarness harness, TimeSpan? after = null)
    {
        harness.Clock.Advance(after ?? TimeSpan.FromMinutes(5));
        BackgroundCycleReport discovery = await harness.RunDiscoveryCycleAsync(TestContext.Current.CancellationToken);
        BackgroundCycleReport background = await harness.RunBackgroundCycleAsync(TestContext.Current.CancellationToken);

        return new BackgroundCycleReport([.. discovery.Outcomes, .. background.Outcomes]);
    }

    [Fact]
    public async Task Active_Directory_that_cannot_be_read_is_written_once_escalated_past_the_staleness_threshold_and_cleared()
    {
        using AcmeServerHarness harness = Harness();
        await MeasureAsync(harness);
        harness.ActiveDirectory.Failure = new InvalidOperationException("The LDAP server is unavailable.");

        await MeasureAsync(harness);
        await MeasureAsync(harness);

        AdminEvent unreadable = Assert.Single(harness.AdminEventSink.Of(AdminEvents.ActiveDirectoryUnreadable));
        Assert.Equal("The LDAP server is unavailable.", unreadable.Field(AdminFieldNames.Reason));
        Assert.Equal("2026-03-01T12:05:00Z", unreadable.Field(AdminFieldNames.LastRefreshedAt));
        Assert.Equal("2026-03-01T12:10:00Z", unreadable.Field(AdminFieldNames.Since));
        Assert.Empty(harness.AdminEventSink.Of(AdminEvents.ActiveDirectoryUnreadableTooLong));

        await MeasureAsync(harness, TimeSpan.FromMinutes(6));

        AdminEvent tooLong = Assert.Single(harness.AdminEventSink.Of(AdminEvents.ActiveDirectoryUnreadableTooLong));
        Assert.Equal(unreadable.Condition, tooLong.Condition);
        Assert.Equal("2026-03-01T12:10:00Z", tooLong.Field(AdminFieldNames.Since));

        harness.ActiveDirectory.Failure = null;
        await MeasureAsync(harness);

        AdminEvent readable = Assert.Single(harness.AdminEventSink.Of(AdminEvents.ActiveDirectoryReadable));
        Assert.Equal(unreadable.Condition, readable.Condition);
    }

    [Fact]
    public async Task Active_Directory_unreadable_since_the_clock_was_set_back_is_escalated_a_full_staleness_threshold_after_the_last_read()
    {
        // The view's age is measured on the monotonic clock, so a clock set back a day does not
        // hold the escalation off for a day.
        SettableClock clock = new(new DateTimeOffset(2026, 3, 1, 12, 0, 0, TimeSpan.Zero));
        using AcmeServerHarness harness = Harness().WithClock(clock);
        await harness.RunAllCyclesAsync(TestContext.Current.CancellationToken);
        harness.ActiveDirectory.Failure = new InvalidOperationException("The LDAP server is unavailable.");
        clock.Now -= TimeSpan.FromDays(1);

        clock.Now += TimeSpan.FromMinutes(5);
        await RefreshThenMeasureAsync();

        AdminEvent unreadable = Assert.Single(harness.AdminEventSink.Of(AdminEvents.ActiveDirectoryUnreadable));
        Assert.Equal("2026-03-01T12:00:00Z", unreadable.Field(AdminFieldNames.LastRefreshedAt));
        Assert.Empty(harness.AdminEventSink.Of(AdminEvents.ActiveDirectoryUnreadableTooLong));

        clock.Now += TimeSpan.FromMinutes(11);
        await RefreshThenMeasureAsync();

        AdminEvent tooLong = Assert.Single(harness.AdminEventSink.Of(AdminEvents.ActiveDirectoryUnreadableTooLong));
        Assert.Equal(unreadable.Condition, tooLong.Condition);
        Assert.Equal("2026-03-01T12:00:00Z", tooLong.Field(AdminFieldNames.LastRefreshedAt));

        async Task RefreshThenMeasureAsync()
        {
            await harness.RunDiscoveryCycleAsync(TestContext.Current.CancellationToken);
            await harness.RunBackgroundCycleAsync(TestContext.Current.CancellationToken);
        }
    }

    [Fact]
    public async Task Active_Directory_never_read_is_an_Error_at_once_and_no_template_condition_is_raised_without_a_view()
    {
        using AcmeServerHarness harness = Harness();
        harness.ActiveDirectory.Failure = new InvalidOperationException("The LDAP server is unavailable.");

        await MeasureAsync(harness);

        AdminEvent tooLong = Assert.Single(harness.AdminEventSink.Of(AdminEvents.ActiveDirectoryUnreadableTooLong));
        Assert.Equal("-", tooLong.Field(AdminFieldNames.LastRefreshedAt));
        Assert.Empty(harness.AdminEventSink.Of(AdminEvents.ActiveDirectoryUnreadable));
        Assert.Empty(harness.AdminEventSink.Of(AdminEvents.NoCertificateTemplateServable));
    }

    [Fact]
    public async Task An_Enrollment_Identity_the_directory_cannot_resolve_is_written_with_its_reason_and_cleared_once_resolved()
    {
        using AcmeServerHarness harness = Harness();
        harness.ActiveDirectory.EnrollmentIdentityUnresolved = "the Who-Am-I operation is not supported";

        await MeasureAsync(harness);
        await MeasureAsync(harness);

        AdminEvent unresolved = Assert.Single(harness.AdminEventSink.Of(AdminEvents.EnrollmentIdentityUnresolved));
        Assert.Equal("the Who-Am-I operation is not supported", unresolved.Field(AdminFieldNames.Reason));

        harness.ActiveDirectory.EnrollmentIdentityUnresolved = null;
        await MeasureAsync(harness);

        Assert.Equal(unresolved.Condition, Assert.Single(harness.AdminEventSink.Of(AdminEvents.EnrollmentIdentityResolved)).Condition);
    }

    [Fact]
    public async Task No_Servable_template_is_an_Error_evaluated_on_the_first_view_and_cleared_once_one_is_served()
    {
        using AcmeServerHarness harness = Harness(new CertificateTemplateSpec("AcmeWebServer") { IsOfflineTemplate = false });

        await MeasureAsync(harness);

        AdminEvent none = Assert.Single(harness.AdminEventSink.Of(AdminEvents.NoCertificateTemplateServable));

        harness.ActiveDirectory.Replace(new CertificateTemplateSpec("AcmeWebServer"));
        await MeasureAsync(harness);

        Assert.Equal(none.Condition, Assert.Single(harness.AdminEventSink.Of(AdminEvents.DefaultCertificateTemplateSelected)).Condition);
    }

    [Fact]
    public async Task Templates_served_with_none_chosen_for_Server_Authentication_are_a_Warning()
    {
        using AcmeServerHarness harness = Harness(
            new CertificateTemplateSpec("AcmeClient") { ExtendedKeyUsages = [CertificateTemplateSpec.ClientAuthentication] });

        await MeasureAsync(harness);

        Assert.Single(harness.AdminEventSink.Of(AdminEvents.NoDefaultCertificateTemplate));
        Assert.Empty(harness.AdminEventSink.Of(AdminEvents.NoCertificateTemplateServable));
    }

    [Fact]
    public async Task A_template_chosen_for_Server_Authentication_for_one_key_is_enough_though_another_key_finds_none()
    {
        // The ML-DSA template serves Client Authentication only, so a client sending that key and
        // asking for nothing special finds no template; one sending the ECDSA key does, and some
        // client being served is what keeps the condition away.
        using AcmeServerHarness harness = Harness(
            new CertificateTemplateSpec("AcmeWebServer"),
            new CertificateTemplateSpec("AcmeClientPqc") { KeyAlgorithm = "ML-DSA:65", MinimumKeySize = 15616, ExtendedKeyUsages = [CertificateTemplateSpec.ClientAuthentication] });

        await MeasureAsync(harness);

        Assert.Empty(harness.AdminEventSink.Of(AdminEvents.NoDefaultCertificateTemplate));
        Assert.Empty(harness.AdminEventSink.Of(AdminEvents.DefaultCertificateTemplateAmbiguous));
    }

    [Fact]
    public async Task Two_templates_tying_for_Server_Authentication_are_a_Warning_naming_both()
    {
        using AcmeServerHarness harness = Harness(new CertificateTemplateSpec("AcmeWebServer"), new CertificateTemplateSpec("AcmeWebServer2"));

        await MeasureAsync(harness);

        AdminEvent tied = Assert.Single(harness.AdminEventSink.Of(AdminEvents.DefaultCertificateTemplateAmbiguous));
        Assert.Equal("AcmeWebServer AcmeWebServer2", tied.Field(AdminFieldNames.CertificateTemplates));
        Assert.Empty(harness.AdminEventSink.Of(AdminEvents.NoDefaultCertificateTemplate));
    }

    [Fact]
    public async Task Two_templates_tying_for_other_usages_are_a_Warning_naming_the_request_and_cleared_once_one_is_chosen()
    {
        // A client asking for Client Authentication with an ECDSA P-256 key is refused with
        // ambiguousProfile, though the default rows are served.
        using AcmeServerHarness harness = Harness(
            new CertificateTemplateSpec("AcmeWebServer"),
            new CertificateTemplateSpec("AcmeClient") { ExtendedKeyUsages = [CertificateTemplateSpec.ClientAuthentication] },
            new CertificateTemplateSpec("AcmeClient2") { ExtendedKeyUsages = [CertificateTemplateSpec.ClientAuthentication] });

        await MeasureAsync(harness);
        await MeasureAsync(harness);

        AdminEvent tied = Assert.Single(harness.AdminEventSink.Of(AdminEvents.TemplateSelectionAmbiguous));
        Assert.Equal("TemplateSelectionAmbiguous/1.3.6.1.5.5.7.3.2/ECDSA P-256", tied.Condition);
        Assert.Equal("Client Authentication", tied.Field(AdminFieldNames.ExtendedKeyUsages));
        Assert.Equal("ECDSA P-256 keys", tied.Field(AdminFieldNames.Keys));
        Assert.Equal("AcmeClient AcmeClient2", tied.Field(AdminFieldNames.CertificateTemplates));
        Assert.Empty(harness.AdminEventSink.Of(AdminEvents.DefaultCertificateTemplateAmbiguous));

        harness.ActiveDirectory.Replace(new CertificateTemplateSpec("AcmeClient2") { ExtendedKeyUsages = [CertificateTemplateSpec.ClientAuthentication] }.ForRsa());
        await MeasureAsync(harness);

        AdminEvent resolved = Assert.Single(harness.AdminEventSink.Of(AdminEvents.TemplateSelectionResolved));
        Assert.Equal(tied.Condition, resolved.Condition);
        Assert.Equal(tied.Field(AdminFieldNames.Since), resolved.Field(AdminFieldNames.Since));
        Assert.Equal("Client Authentication", resolved.Field(AdminFieldNames.ExtendedKeyUsages));
        Assert.Equal("ECDSA P-256 keys", resolved.Field(AdminFieldNames.Keys));
    }

    [Fact]
    public async Task A_template_that_was_served_and_stops_is_written_with_its_defect_and_cleared_once_served_again()
    {
        using AcmeServerHarness harness = Harness(
            new CertificateTemplateSpec("AcmeWebServer"),
            new CertificateTemplateSpec("User") { IsOfflineTemplate = false, ExtendedKeyUsages = [CertificateTemplateSpec.ClientAuthentication] });
        await MeasureAsync(harness);

        harness.ActiveDirectory.Replace(new CertificateTemplateSpec("AcmeWebServer") { IsOfflineTemplate = false });
        await MeasureAsync(harness);
        await MeasureAsync(harness);

        AdminEvent stopped = Assert.Single(harness.AdminEventSink.Of(AdminEvents.PublishedTemplateNoLongerServable));
        Assert.Equal("AcmeWebServer", stopped.Field(AdminFieldNames.CertificateTemplate));
        Assert.Equal(CertificationAuthorityName, stopped.Field(AdminFieldNames.CertificationAuthority));
        Assert.Equal(nameof(ServabilityDefect.NotOfflineTemplate), stopped.Field(AdminFieldNames.Reason));

        harness.ActiveDirectory.Replace(new CertificateTemplateSpec("AcmeWebServer"));
        await MeasureAsync(harness);

        Assert.Equal(stopped.Condition, Assert.Single(harness.AdminEventSink.Of(AdminEvents.PublishedTemplateServableAgain)).Condition);
    }

    [Fact]
    public async Task A_template_served_before_a_restart_or_by_another_node_and_not_Servable_now_is_written_and_cleared_once_served_again()
    {
        // The database says it was served: by this ACME Server before it restarted, or by another
        // node of the farm. This process has never seen it Servable.
        using AcmeServerHarness harness = Harness(
            new CertificateTemplateSpec("AcmeWebServer"),
            new CertificateTemplateSpec("AcmeWebServer2") { IsOfflineTemplate = false });
        await RecordServedAsync(harness, new ServedCertificateTemplate(CertificationAuthorityName, TestOids.For("AcmeWebServer2")));

        await MeasureAsync(harness);

        AdminEvent stopped = Assert.Single(harness.AdminEventSink.Of(AdminEvents.PublishedTemplateNoLongerServable));
        Assert.Equal("AcmeWebServer2", stopped.Field(AdminFieldNames.CertificateTemplate));

        harness.ActiveDirectory.Replace(new CertificateTemplateSpec("AcmeWebServer2"));
        await MeasureAsync(harness);

        Assert.Equal(stopped.Condition, Assert.Single(harness.AdminEventSink.Of(AdminEvents.PublishedTemplateServableAgain)).Condition);
    }

    [Fact]
    public async Task A_template_the_database_already_holds_as_served_is_not_recorded_a_second_time()
    {
        // Another node recorded it; this process sees it Servable too. Recording it again would
        // only be a duplicate key the store recovers from, which the database logs as a failed save.
        using AcmeServerHarness harness = Harness();
        await RecordServedAsync(harness, new ServedCertificateTemplate(CertificationAuthorityName, TestOids.For("AcmeWebServer")));

        (await MeasureAsync(harness)).AssertSucceeded();

        Assert.Equal([new ServedCertificateTemplate(CertificationAuthorityName, TestOids.For("AcmeWebServer"))], await ServedAsync(harness));
        Assert.DoesNotContain(
            harness.Log.Entries,
            entry => entry.Category.StartsWith("Microsoft.EntityFrameworkCore", StringComparison.Ordinal) && entry.Level >= LogLevel.Warning);
    }

    [Fact]
    public async Task A_template_seen_Servable_is_recorded_as_served_for_a_restart_and_the_other_nodes_and_one_never_served_is_not()
    {
        using AcmeServerHarness harness = Harness(
            new CertificateTemplateSpec("AcmeWebServer"),
            new CertificateTemplateSpec("User") { IsOfflineTemplate = false, ExtendedKeyUsages = [CertificateTemplateSpec.ClientAuthentication] });

        await MeasureAsync(harness);
        await MeasureAsync(harness);

        Assert.Equal(
            [new ServedCertificateTemplate(CertificationAuthorityName, TestOids.For("AcmeWebServer"))],
            await ServedAsync(harness));
    }

    [Fact]
    public async Task While_the_database_is_down_a_template_this_process_served_is_still_written_and_the_other_conditions_are_measured()
    {
        using AcmeServerHarness harness = Harness().WithDatabaseDownAtStart();
        await MeasureAsync(harness);

        harness.ActiveDirectory.Replace(new CertificateTemplateSpec("AcmeWebServer") { IsOfflineTemplate = false });
        harness.ActiveDirectory.EnrollmentIdentityUnresolved = "the Who-Am-I operation is not supported";
        await MeasureAsync(harness);

        Assert.Single(harness.AdminEventSink.Of(AdminEvents.PublishedTemplateNoLongerServable));
        Assert.Single(harness.AdminEventSink.Of(AdminEvents.EnrollmentIdentityUnresolved));

        // That the Published Templates served could not be read or recorded is a Warning of its own.
        Assert.Contains(
            harness.Log.Entries,
            entry => entry.Category == typeof(DiscoveryConditionsWorkUnit).FullName &&
                entry.Level == LogLevel.Warning &&
                entry.Message.StartsWith("The Published Templates served before could not be read or recorded", StringComparison.Ordinal) &&
                entry.Exception is not null);

        // Once it answers again, what this process saw is recorded.
        harness.DatabaseOutage.IsDown = false;
        await MeasureAsync(harness);

        Assert.Equal([new ServedCertificateTemplate(CertificationAuthorityName, TestOids.For("AcmeWebServer"))], await ServedAsync(harness));
    }

    private static async Task RecordServedAsync(AcmeServerHarness harness, ServedCertificateTemplate served)
    {
        await using AsyncServiceScope scope = harness.Services.CreateAsyncScope();
        AcmeDbContext database = scope.ServiceProvider.GetRequiredService<AcmeDbContext>();
        database.ServedCertificateTemplates.Add(served);
        await database.SaveChangesAsync(TestContext.Current.CancellationToken);
    }

    private static async Task<List<ServedCertificateTemplate>> ServedAsync(AcmeServerHarness harness)
    {
        await using AsyncServiceScope scope = harness.Services.CreateAsyncScope();

        return await scope.ServiceProvider.GetRequiredService<AcmeDbContext>().ServedCertificateTemplates
            .AsNoTracking()
            .ToListAsync(TestContext.Current.CancellationToken);
    }

    [Fact]
    public async Task A_Certification_Authority_that_cannot_be_reached_is_written_with_its_only_template_and_both_clear_when_it_answers()
    {
        using AcmeServerHarness harness = Harness();
        harness.CertificationAuthorityClient.ProbeFailure = new InvalidOperationException("The RPC server is unavailable.");

        await MeasureAsync(harness);
        await MeasureAsync(harness);

        AdminEvent unreachable = Assert.Single(harness.AdminEventSink.Of(AdminEvents.CertificationAuthorityCannotBeReached));
        Assert.Equal(CertificationAuthorityName, unreachable.Field(AdminFieldNames.CertificationAuthority));
        Assert.Equal("The RPC server is unavailable.", unreachable.Field(AdminFieldNames.Reason));
        AdminEvent template = Assert.Single(harness.AdminEventSink.Of(AdminEvents.CertificateTemplateUnreachable));
        Assert.Equal(AdminEventLevel.Error, template.Level);
        Assert.Equal("AcmeWebServer", template.Field(AdminFieldNames.CertificateTemplate));
        Assert.Equal(CertificationAuthorityName, template.Field(AdminFieldNames.CertificationAuthorities));

        harness.CertificationAuthorityClient.ProbeFailure = null;
        await MeasureAsync(harness);

        AdminEvent reachable = Assert.Single(harness.AdminEventSink.Of(AdminEvents.CertificationAuthorityCanBeReached));
        Assert.Equal(unreachable.Condition, reachable.Condition);
        Assert.Equal(unreachable.Field(AdminFieldNames.Since), reachable.Field(AdminFieldNames.Since));
        AdminEvent templateReachable = Assert.Single(harness.AdminEventSink.Of(AdminEvents.CertificateTemplateReachable));
        Assert.Equal(template.Condition, templateReachable.Condition);
        Assert.Equal(template.Field(AdminFieldNames.Since), templateReachable.Field(AdminFieldNames.Since));
    }

    [Fact]
    public async Task A_Certification_Authority_unreachable_across_several_probe_rounds_clears_with_the_Since_it_was_first_written_with()
    {
        // An administrator, or the lab, pairs the clear with its beginning by Condition and Since.
        using AcmeServerHarness harness = Harness();
        harness.CertificationAuthorityClient.ProbeFailure = new InvalidOperationException("The RPC server is unavailable.");

        await MeasureAsync(harness);
        AdminEvent unreachable = Assert.Single(harness.AdminEventSink.Of(AdminEvents.CertificationAuthorityCannotBeReached));
        AdminEvent template = Assert.Single(harness.AdminEventSink.Of(AdminEvents.CertificateTemplateUnreachable));

        for (int round = 0; round < 4; round++)
        {
            await MeasureAsync(harness, TimeSpan.FromMinutes(20));
        }

        harness.CertificationAuthorityClient.ProbeFailure = null;
        await MeasureAsync(harness);

        Assert.Single(harness.AdminEventSink.Of(AdminEvents.CertificationAuthorityCannotBeReached));
        Assert.Equal(unreachable.Field(AdminFieldNames.Since), Assert.Single(harness.AdminEventSink.Of(AdminEvents.CertificationAuthorityCanBeReached)).Field(AdminFieldNames.Since));
        Assert.Equal(template.Field(AdminFieldNames.Since), Assert.Single(harness.AdminEventSink.Of(AdminEvents.CertificateTemplateReachable)).Field(AdminFieldNames.Since));
    }

    [Fact]
    public async Task A_template_still_served_by_a_reachable_Certification_Authority_is_not_written_as_unreachable()
    {
        using AcmeServerHarness harness = Harness().WithCertificationAuthority("CONTOSO-ISSUING-CA2", new CertificateTemplateSpec("AcmeWebServer"));
        harness.CertificationAuthorityClient.ProbeFailures[AcmeServerHarness.ConfigurationStringOf(CertificationAuthorityName)] =
            new InvalidOperationException("The RPC server is unavailable.");

        await MeasureAsync(harness);

        Assert.Single(harness.AdminEventSink.Of(AdminEvents.CertificationAuthorityCannotBeReached));
        Assert.Empty(harness.AdminEventSink.Of(AdminEvents.CertificateTemplateUnreachable));
    }

    [Fact]
    public async Task Revocation_that_cannot_reach_a_Certification_Authority_is_written_and_escalated_to_the_missing_permission_and_cleared()
    {
        using AcmeServerHarness harness = Harness().WithSetting("Acme:Revocation:Enabled", "true");
        harness.CertificationAuthorityClient.AdministrationProbeFailure = new InvalidOperationException("The RPC server is unavailable.");

        await MeasureAsync(harness);

        AdminEvent blocked = Assert.Single(harness.AdminEventSink.Of(AdminEvents.RevocationPathBlocked));
        Assert.Equal("The RPC server is unavailable.", blocked.Field(AdminFieldNames.Reason));

        harness.CertificationAuthorityClient.AdministrationProbeFailure = new AdministrationDeniedException("Access is denied.", null);
        await MeasureAsync(harness);

        AdminEvent denied = Assert.Single(harness.AdminEventSink.Of(AdminEvents.RevocationPermissionMissing));
        Assert.Equal(blocked.Condition, denied.Condition);
        Assert.Equal(blocked.Field(AdminFieldNames.Since), denied.Field(AdminFieldNames.Since));

        harness.CertificationAuthorityClient.AdministrationProbeFailure = null;
        await MeasureAsync(harness);

        Assert.Equal(blocked.Condition, Assert.Single(harness.AdminEventSink.Of(AdminEvents.RevocationUsable)).Condition);
    }

    [Fact]
    public async Task Revocation_that_is_disabled_raises_nothing_about_the_administration_interface()
    {
        using AcmeServerHarness harness = Harness().WithSetting("Acme:Revocation:Enabled", "false");
        harness.CertificationAuthorityClient.AdministrationProbeFailure = new InvalidOperationException("The RPC server is unavailable.");

        (await MeasureAsync(harness)).AssertSucceeded();

        Assert.Empty(harness.AdminEventSink.Of(AdminEvents.RevocationPathBlocked));
    }

    [Fact]
    public async Task A_Certification_Authority_whose_directory_permissions_deny_requests_is_written_once_and_cleared_when_granted()
    {
        using AcmeServerHarness harness = Harness();
        harness.ActiveDirectory.SetEnrollPermitted(CertificationAuthorityName, permitted: false);

        await MeasureAsync(harness);
        await MeasureAsync(harness);

        AdminEvent refuses = Assert.Single(harness.AdminEventSink.Of(AdminEvents.CertificationAuthorityRefusesRequests));
        Assert.StartsWith("the Enroll permission (Request Certificates)", refuses.Field(AdminFieldNames.Reason), StringComparison.Ordinal);

        harness.ActiveDirectory.SetEnrollPermitted(CertificationAuthorityName, permitted: true);
        await MeasureAsync(harness);

        Assert.Equal(refuses.Condition, Assert.Single(harness.AdminEventSink.Of(AdminEvents.CertificationAuthorityAcceptsRequests)).Condition);
    }

    [Fact]
    public async Task A_Certification_Authority_that_refuses_when_asked_is_written_as_refusing_itself()
    {
        using AcmeServerHarness harness = Harness();
        harness.CertificationAuthorityClient.ProbeFailure = new EnrollmentRefusedException("Access is denied.", unchecked((int)0x80070005), new InvalidOperationException());

        await MeasureAsync(harness);

        AdminEvent refuses = Assert.Single(harness.AdminEventSink.Of(AdminEvents.CertificationAuthorityRefusesRequests));
        Assert.StartsWith("the Certification Authority refused when it was last asked", refuses.Field(AdminFieldNames.Reason), StringComparison.Ordinal);
    }

    [Fact]
    public async Task A_Certification_Authority_certificate_that_shortens_a_template_s_certificates_is_written_and_cleared_on_renewal()
    {
        using AcmeServerHarness harness = Harness();
        harness.ActiveDirectory.SetCertificationAuthorityCertificates(
            CertificationAuthorityName,
            CertificationAuthorityCertificates.Subordinate(new DateTimeOffset(2027, 4, 1, 0, 0, 0, TimeSpan.Zero)));

        await MeasureAsync(harness);

        AdminEvent shortened = Assert.Single(harness.AdminEventSink.Of(AdminEvents.CertificatesShortenedByCertificationAuthorityExpiry));
        Assert.Equal("AcmeWebServer", shortened.Field(AdminFieldNames.CertificateTemplate));
        Assert.Equal("2027-04-01T00:00:00Z", shortened.Field(AdminFieldNames.ExpiresAt));

        harness.ActiveDirectory.SetCertificationAuthorityCertificates(CertificationAuthorityName, CertificationAuthorityCertificates.Subordinate());
        await MeasureAsync(harness);

        Assert.Equal(shortened.Condition, Assert.Single(harness.AdminEventSink.Of(AdminEvents.CertificatesNoLongerShortened)).Condition);
    }

    [Fact]
    public async Task A_root_issuing_directly_is_written_and_cleared_once_it_is_a_subordinate()
    {
        using AcmeServerHarness harness = Harness();
        harness.ActiveDirectory.SetCertificationAuthorityCertificates(CertificationAuthorityName, CertificationAuthorityCertificates.Root());

        await MeasureAsync(harness);

        AdminEvent root = Assert.Single(harness.AdminEventSink.Of(AdminEvents.IssuingCertificationAuthorityIsRoot));
        Assert.Equal(CertificationAuthorityName, root.Field(AdminFieldNames.CertificationAuthority));

        harness.ActiveDirectory.SetCertificationAuthorityCertificates(CertificationAuthorityName, CertificationAuthorityCertificates.Subordinate());
        await MeasureAsync(harness);

        Assert.Equal(root.Condition, Assert.Single(harness.AdminEventSink.Of(AdminEvents.IssuingCertificationAuthorityNoLongerRoot)).Condition);
    }

    [Fact]
    public async Task Two_Certification_Authorities_under_one_name_are_written_and_cleared_once_the_name_is_their_own()
    {
        using AcmeServerHarness harness = Harness();
        harness.CertificationAuthorityClient.NameCollisions = [new CertificationAuthorityNameCollision("CONTOSO-CA", ["CONTOSO-CA", "CONTOSO-CA-1"])];

        await MeasureAsync(harness);

        AdminEvent shared = Assert.Single(harness.AdminEventSink.Of(AdminEvents.CertificationAuthorityNameShared));
        Assert.Equal("CONTOSO-CA", shared.Field(AdminFieldNames.Name));
        Assert.Equal("CONTOSO-CA CONTOSO-CA-1", shared.Field(AdminFieldNames.CertificationAuthorities));

        harness.CertificationAuthorityClient.NameCollisions = [];
        await MeasureAsync(harness);

        Assert.Equal(shared.Condition, Assert.Single(harness.AdminEventSink.Of(AdminEvents.CertificationAuthorityNameNoLongerShared)).Condition);
    }

    [Fact]
    public async Task A_healthy_deployment_writes_no_Admin_Event()
    {
        using AcmeServerHarness harness = Harness();
        harness.ActiveDirectory.SetCertificationAuthorityCertificates(CertificationAuthorityName, CertificationAuthorityCertificates.Subordinate());

        (await MeasureAsync(harness)).AssertSucceeded();
        (await MeasureAsync(harness)).AssertSucceeded();

        Assert.Empty(harness.AdminEventSink.Written);
    }
}
