using Microsoft.Extensions.DependencyInjection;
using TameMyCerts.Acme.Domain.Administration;
using TameMyCerts.Acme.Domain.BackgroundWork;
using TameMyCerts.Acme.Server.Health;
using TameMyCerts.Acme.Server.Tests.Harness;

namespace TameMyCerts.Acme.Server.Tests.Health;

/// <summary>
/// A stalled discovery cycle runs nothing, its own watchdog included, so the background cycle
/// watches it: Admin Event 6120 once no probe round has completed for three probe intervals plus
/// three call deadlines, 6121 once one does (ADR 0009).
/// </summary>
public sealed class DiscoveryCycleWatchdogTests
{
    /// <summary>Three one-minute probe intervals plus three one-minute call deadlines.</summary>
    private static readonly TimeSpan s_threshold = TimeSpan.FromMinutes(6);

    private static AcmeServerHarness Harness() =>
        new AcmeServerHarness().WithCertificationAuthority("CONTOSO-ISSUING-CA", new CertificateTemplateSpec("AcmeWebServer"));

    private static Task<BackgroundCycleReport> RunBackgroundCycleOnlyAsync(AcmeServerHarness harness) =>
        harness.Services.GetRequiredService<IBackgroundCycle>().RunOnceAsync(TestContext.Current.CancellationToken);

    [Fact]
    public async Task No_probe_round_for_longer_than_the_threshold_is_a_stalled_discovery_cycle_until_one_completes()
    {
        using AcmeServerHarness harness = Harness();
        await harness.RunAllCyclesAsync(TestContext.Current.CancellationToken);

        harness.Clock.Advance(s_threshold);
        await RunBackgroundCycleOnlyAsync(harness);

        Assert.Empty(harness.AdminEventSink.Written);

        harness.Clock.Advance(TimeSpan.FromSeconds(1));
        await RunBackgroundCycleOnlyAsync(harness);

        AdminEvent stalled = Assert.Single(harness.AdminEventSink.Written);
        Assert.Equal(AdminEvents.DiscoveryCycleStalled.Id, stalled.Id);
        Assert.Equal(DiscoveryCycleWatchdogWorkUnit.Condition, stalled.Condition);
        Assert.Equal("2026-03-01T12:00:00Z", stalled.Field(AdminFieldNames.Since));
        Assert.Equal("360", stalled.Field(AdminFieldNames.ThresholdSeconds));

        await harness.RunDiscoveryCycleAsync(TestContext.Current.CancellationToken);
        await RunBackgroundCycleOnlyAsync(harness);

        AdminEvent resumed = harness.AdminEventSink.Written[^1];
        Assert.Equal(AdminEvents.DiscoveryCycleResumed.Id, resumed.Id);
        Assert.Equal("2026-03-01T12:00:00Z", resumed.Field(AdminFieldNames.Since));
        Assert.Equal(2, harness.AdminEventSink.Written.Count);
    }

    [Fact]
    public async Task A_clock_set_back_behind_the_last_round_restarts_the_wait_where_the_set_back_was_noticed()
    {
        using AcmeServerHarness harness = Harness();
        await harness.RunAllCyclesAsync(TestContext.Current.CancellationToken);

        // The clock is set back a day, by a snapshot restore or by hand, and the discovery cycle
        // stalls at once: the last round now lies ahead of the clock. The wait restarts where the
        // set-back was noticed, rather than once the clock has caught up with the last round, and
        // nothing is raised at the instant of the set-back.
        harness.Clock.AdjustTime(harness.Clock.GetUtcNow().AddDays(-1));
        await RunBackgroundCycleOnlyAsync(harness);

        harness.Clock.Advance(s_threshold);
        await RunBackgroundCycleOnlyAsync(harness);

        Assert.Empty(harness.AdminEventSink.Of(AdminEvents.DiscoveryCycleStalled));

        harness.Clock.Advance(TimeSpan.FromSeconds(1));
        await RunBackgroundCycleOnlyAsync(harness);

        AdminEvent stalled = Assert.Single(harness.AdminEventSink.Of(AdminEvents.DiscoveryCycleStalled));
        Assert.Equal("2026-02-28T12:00:00Z", stalled.Field(AdminFieldNames.Since));

        // A round after the set-back is recorded with the clock's new time and ends the stall.
        await harness.RunDiscoveryCycleAsync(TestContext.Current.CancellationToken);
        await RunBackgroundCycleOnlyAsync(harness);

        Assert.Equal(AdminEvents.DiscoveryCycleResumed.Id, harness.AdminEventSink.Written[^1].Id);
    }

    [Fact]
    public async Task A_clock_set_back_before_the_first_round_restarts_the_wait_where_the_set_back_was_noticed()
    {
        using AcmeServerHarness harness = Harness();
        await RunBackgroundCycleOnlyAsync(harness);

        harness.Clock.AdjustTime(harness.Clock.GetUtcNow().AddDays(-1));
        await RunBackgroundCycleOnlyAsync(harness);

        harness.Clock.Advance(s_threshold + TimeSpan.FromSeconds(1));
        await RunBackgroundCycleOnlyAsync(harness);

        AdminEvent stalled = Assert.Single(harness.AdminEventSink.Of(AdminEvents.DiscoveryCycleStalled));
        Assert.Equal("2026-02-28T12:00:00Z", stalled.Field(AdminFieldNames.Since));
    }

    [Fact]
    public async Task A_discovery_cycle_that_never_completes_a_round_after_the_start_is_measured_from_the_watchdog_s_first_run()
    {
        using AcmeServerHarness harness = Harness();
        await RunBackgroundCycleOnlyAsync(harness);

        harness.Clock.Advance(s_threshold + TimeSpan.FromSeconds(1));
        await RunBackgroundCycleOnlyAsync(harness);

        AdminEvent stalled = Assert.Single(harness.AdminEventSink.Written);
        Assert.Equal(AdminEvents.DiscoveryCycleStalled.Id, stalled.Id);
        Assert.Equal("2026-03-01T12:00:00Z", stalled.Field(AdminFieldNames.Since));
    }
}
