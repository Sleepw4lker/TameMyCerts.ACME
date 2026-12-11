using Microsoft.Extensions.DependencyInjection;
using TameMyCerts.Acme.Domain.Administration;
using TameMyCerts.Acme.Domain.BackgroundWork;
using TameMyCerts.Acme.Server.Health;
using TameMyCerts.Acme.Server.Tests.Harness;

namespace TameMyCerts.Acme.Server.Tests.Health;

/// <summary>
/// A full channel that overwrites discards its oldest Audit Events and says so nowhere in the audit
/// channel. The Readiness Report shows Wrap Pressure to whoever asks; Admin Event 6529 tells the
/// Admin channel, from a read every five minutes, and 6530 says when it is over (ADR 0009).
/// </summary>
public sealed class AuditChannelWrapAdminEventTests
{
    private const long Maximum = 256L * 1024 * 1024;

    private static AuditChannelWrapWorkUnit Unit(AcmeServerHarness harness) =>
        harness.Services.GetServices<IBackgroundWorkUnit>().OfType<AuditChannelWrapWorkUnit>().Single();

    [Fact]
    public async Task A_full_channel_reaching_back_less_than_the_minimum_retention_is_Wrap_Pressure_until_it_is_enlarged()
    {
        using AcmeServerHarness harness = new();
        harness.AuditChannelRegistration.UsedBytes = Maximum;
        harness.AuditChannelRegistration.OldestEvent = harness.Clock.GetUtcNow().AddDays(-2);

        Assert.Equal(BackgroundWorkUnitRun.Ran, await Unit(harness).RunAsync(TestContext.Current.CancellationToken));

        AdminEvent wrapping = Assert.Single(harness.AdminEventSink.Written);
        Assert.Equal(AdminEvents.AuditChannelWrapPressure.Id, wrapping.Id);
        Assert.Equal(AuditChannelWrapWorkUnit.Condition, wrapping.Condition);
        Assert.Equal("2026-03-01T12:00:00Z", wrapping.Field(AdminFieldNames.Since));
        Assert.Equal("268435456", wrapping.Field(AdminFieldNames.UsedBytes));
        Assert.Equal("268435456", wrapping.Field(AdminFieldNames.MaximumBytes));
        Assert.Equal("172800", wrapping.Field(AdminFieldNames.RetentionSeconds));
        Assert.Equal("604800", wrapping.Field(AdminFieldNames.MinimumRetentionSeconds));

        // Inside the interval nothing is read; past it, the enlarged channel has room again.
        harness.AuditChannelRegistration.MaximumBytes = Maximum * 2;
        harness.Clock.Advance(AuditChannelWrapWorkUnit.Interval - TimeSpan.FromSeconds(1));
        Assert.Equal(BackgroundWorkUnitRun.NotDue, await Unit(harness).RunAsync(TestContext.Current.CancellationToken));

        harness.Clock.Advance(TimeSpan.FromSeconds(1));
        Assert.Equal(BackgroundWorkUnitRun.Ran, await Unit(harness).RunAsync(TestContext.Current.CancellationToken));

        AdminEvent cleared = harness.AdminEventSink.Written[^1];
        Assert.Equal(AdminEvents.AuditChannelWrapPressureCleared.Id, cleared.Id);
        Assert.Equal("2026-03-01T12:00:00Z", cleared.Field(AdminFieldNames.Since));
        Assert.Equal(2, harness.AdminEventSink.Written.Count);
    }

    [Fact]
    public async Task Wrap_Pressure_begins_when_the_channel_was_read_however_long_the_read_took()
    {
        using AcmeServerHarness harness = new();
        harness.AuditChannelRegistration.UsedBytes = Maximum;
        harness.AuditChannelRegistration.OldestEvent = harness.Clock.GetUtcNow().AddDays(-2);
        harness.AuditChannelRegistration.ReadingOccupancy = () => harness.Clock.Advance(TimeSpan.FromMinutes(1));

        await Unit(harness).RunAsync(TestContext.Current.CancellationToken);

        // The retention is measured from the time of the read, and the condition is dated by it too.
        AdminEvent wrapping = Assert.Single(harness.AdminEventSink.Written);
        Assert.Equal("2026-03-01T12:00:00Z", wrapping.Field(AdminFieldNames.Since));
        Assert.Equal("172800", wrapping.Field(AdminFieldNames.RetentionSeconds));
    }

    [Fact]
    public async Task A_clock_set_back_behind_the_last_read_reads_the_channel_at_once()
    {
        using AcmeServerHarness harness = new();
        harness.AuditChannelRegistration.UsedBytes = Maximum;
        harness.AuditChannelRegistration.OldestEvent = harness.Clock.GetUtcNow().AddDays(-2);
        await Unit(harness).RunAsync(TestContext.Current.CancellationToken);

        // The clock is set back a day, by a snapshot restore or by hand: the channel, enlarged
        // meanwhile, is read at once rather than once the clock has caught up with the last read.
        harness.AuditChannelRegistration.MaximumBytes = Maximum * 2;
        harness.Clock.AdjustTime(harness.Clock.GetUtcNow().AddDays(-1));
        Assert.Equal(BackgroundWorkUnitRun.Ran, await Unit(harness).RunAsync(TestContext.Current.CancellationToken));

        Assert.Equal(AdminEvents.AuditChannelWrapPressureCleared.Id, harness.AdminEventSink.Written[^1].Id);
    }

    [Fact]
    public async Task An_empty_channel_and_a_young_channel_with_room_to_spare_are_no_condition()
    {
        using AcmeServerHarness harness = new();

        await Unit(harness).RunAsync(TestContext.Current.CancellationToken);
        harness.AuditChannelRegistration.OldestEvent = harness.Clock.GetUtcNow().AddMinutes(-5);
        harness.Clock.Advance(AuditChannelWrapWorkUnit.Interval);
        await Unit(harness).RunAsync(TestContext.Current.CancellationToken);

        Assert.Empty(harness.AdminEventSink.Written);
    }

    [Fact]
    public async Task A_channel_whose_occupancy_cannot_be_read_fails_the_unit_and_leaves_the_condition_as_it_was()
    {
        using AcmeServerHarness harness = new();
        harness.AuditChannelRegistration.ReadFailure = new InvalidOperationException("The specified channel could not be found.");

        await Assert.ThrowsAsync<InvalidOperationException>(() => Unit(harness).RunAsync(TestContext.Current.CancellationToken));

        Assert.Empty(harness.AdminEventSink.Written);
    }

    [Fact]
    public async Task A_failed_read_is_reported_by_the_background_cycle_under_the_unit_s_name()
    {
        using AcmeServerHarness harness = new();
        harness.AuditChannelRegistration.ReadFailure = new InvalidOperationException("The specified channel could not be found.");

        BackgroundCycleReport report = await harness.RunBackgroundCycleAsync(TestContext.Current.CancellationToken);

        BackgroundWorkUnitOutcome failed = Assert.Single(report.Outcomes, outcome => outcome.Failure is not null);
        Assert.Equal("Audit channel Wrap Pressure", failed.Name);
        Assert.Equal("The specified channel could not be found.", failed.Failure);
    }
}
