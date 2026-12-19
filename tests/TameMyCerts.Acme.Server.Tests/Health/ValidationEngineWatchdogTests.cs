using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using TameMyCerts.Acme.Domain.Administration;
using TameMyCerts.Acme.Domain.BackgroundWork;
using TameMyCerts.Acme.Server.Health;
using TameMyCerts.Acme.Server.Hosting;
using TameMyCerts.Acme.Server.Tests.Harness;
using TameMyCerts.Acme.Validation;

namespace TameMyCerts.Acme.Server.Tests.Health;

/// <summary>
/// The Validation engine cannot report its own stall, so the background cycle measures its queue:
/// a Challenge due for longer than the sum of the retry delays plus the background interval is one
/// the engine is not attempting. The Readiness Report's <c>validation</c> member and Admin Events
/// 6420 to 6422 say so (ADR 0009, ADR 0028).
/// </summary>
public sealed class ValidationEngineWatchdogTests
{
    private const string DnsName = "www.example.test";
    private const string SecondDnsName = "mail.example.test";

    /// <summary>The default retry delays, 5 and 15 seconds, plus the 30-second background interval.</summary>
    private static readonly TimeSpan s_threshold = TimeSpan.FromSeconds(50);

    private static AcmeServerHarness Harness() =>
        new AcmeServerHarness().WithCertificationAuthority("CONTOSO-ISSUING-CA", new CertificateTemplateSpec("AcmeWebServer"));

    /// <summary>The background cycle alone, without the Validation engine's pass that the harness runs after it.</summary>
    private static Task<BackgroundCycleReport> RunBackgroundCycleOnlyAsync(AcmeServerHarness harness) =>
        harness.Services.GetRequiredService<IBackgroundCycle>().RunOnceAsync(TestContext.Current.CancellationToken);

    private static async Task<string> ValidationMemberAsync(AcmeServerHarness harness)
    {
        string body = (await AcmeTestClient.ReadinessAsync(harness, TestContext.Current.CancellationToken)).Body;
        int start = body.IndexOf("\"validation\":", StringComparison.Ordinal) + "\"validation\":".Length;

        return body[start..body.IndexOf(",\"auditSink\":", start, StringComparison.Ordinal)];
    }

    [Fact]
    public async Task A_Challenge_due_for_longer_than_the_threshold_is_a_stall_until_the_engine_has_attempted_it()
    {
        using AcmeServerHarness harness = Harness();
        using AcmeTestClient client = new(harness);
        await client.RegisterAsync(TestContext.Current.CancellationToken);
        AcmeChallenge challenge = await client.StartHttpChallengeAsync(DnsName, TestContext.Current.CancellationToken);
        string authorizationId = challenge.AuthorizationUrl![(challenge.AuthorizationUrl!.LastIndexOf('/') + 1)..];

        harness.Clock.Advance(s_threshold);
        await RunBackgroundCycleOnlyAsync(harness);

        Assert.Equal(
            """{"status":"healthy","state":"running","measuredAt":"2026-03-01T12:00:50Z","thresholdSeconds":50,"overdueChallenges":0}""",
            await ValidationMemberAsync(harness));
        Assert.Empty(harness.AdminEventSink.Written);

        harness.Clock.Advance(TimeSpan.FromSeconds(1));
        await RunBackgroundCycleOnlyAsync(harness);

        Assert.Equal(
            """{"status":"degraded","state":"stalled","measuredAt":"2026-03-01T12:00:51Z","thresholdSeconds":50,"overdueChallenges":1,"oldestDueAt":"2026-03-01T12:00:00Z","detail":"Challenges have been due for longer than the sum of the retry delays plus the background interval: the Validation engine is not attempting them, so Orders are not becoming ready. A backlog left while the ACME Server was stopped clears once it is worked off; otherwise see the Diagnostic Log. Admin Event 6420 was written."}""",
            await ValidationMemberAsync(harness));
        AdminEvent stalled = Assert.Single(harness.AdminEventSink.Written);
        Assert.Equal(AdminEvents.ValidationChallengesOverdue.Id, stalled.Id);
        Assert.Equal(ValidationEngineCheck.Condition, stalled.Condition);
        Assert.Equal("2026-03-01T12:00:00Z", stalled.Field(AdminFieldNames.Since));
        Assert.Equal(authorizationId, stalled.Field(AdminFieldNames.SampleIds));
        Assert.Equal("1", stalled.Field(AdminFieldNames.OverdueChallenges));
        Assert.Equal("50", stalled.Field(AdminFieldNames.ThresholdSeconds));

        // The engine attempts it; the measurement before that pass still finds it, and the next one does not.
        client.PublishHttpResponse(harness, DnsName, challenge);
        await harness.RunBackgroundCycleAsync(TestContext.Current.CancellationToken);
        await RunBackgroundCycleOnlyAsync(harness);

        AdminEvent resumed = Assert.Single(harness.AdminEventSink.Of(AdminEvents.ValidationResumed));
        Assert.Equal("2026-03-01T12:00:00Z", resumed.Field(AdminFieldNames.Since));
        Assert.Equal(ValidationEngineCheck.Condition, resumed.Condition);
        Assert.Equal(2, harness.AdminEventSink.Written.Count);
        Assert.StartsWith("{\"status\":\"healthy\",\"state\":\"running\",", await ValidationMemberAsync(harness), StringComparison.Ordinal);
    }

    [Fact]
    public async Task A_stall_that_moves_on_to_a_later_Challenge_clears_with_the_beginning_that_was_written()
    {
        using AcmeServerHarness harness = Harness();
        using AcmeTestClient client = new(harness);
        await client.RegisterAsync(TestContext.Current.CancellationToken);
        AcmeChallenge first = await client.StartHttpChallengeAsync(DnsName, TestContext.Current.CancellationToken);

        harness.Clock.Advance(s_threshold + TimeSpan.FromSeconds(1));
        await RunBackgroundCycleOnlyAsync(harness);

        AdminEvent stalled = Assert.Single(harness.AdminEventSink.Written);
        Assert.Equal("2026-03-01T12:00:00Z", stalled.Field(AdminFieldNames.Since));

        // The engine works off the first Challenge; a second one, due at 12:05, is overdue in turn
        // before any measurement finds the queue clear, so 6420 is not due again.
        client.PublishHttpResponse(harness, DnsName, first);
        await harness.RunBackgroundCycleAsync(TestContext.Current.CancellationToken);
        harness.Clock.Advance(new DateTimeOffset(2026, 3, 1, 12, 5, 0, TimeSpan.Zero) - harness.Clock.GetUtcNow());
        AcmeChallenge second = await client.StartHttpChallengeAsync(SecondDnsName, TestContext.Current.CancellationToken);
        harness.Clock.Advance(s_threshold + TimeSpan.FromSeconds(1));
        await RunBackgroundCycleOnlyAsync(harness);

        Assert.Contains(""""oldestDueAt":"2026-03-01T12:05:00Z"""", await ValidationMemberAsync(harness), StringComparison.Ordinal);
        Assert.Single(harness.AdminEventSink.Written);

        client.PublishHttpResponse(harness, SecondDnsName, second);
        await harness.RunBackgroundCycleAsync(TestContext.Current.CancellationToken);
        await RunBackgroundCycleOnlyAsync(harness);

        AdminEvent resumed = Assert.Single(harness.AdminEventSink.Of(AdminEvents.ValidationResumed));
        Assert.Equal("2026-03-01T12:00:00Z", resumed.Field(AdminFieldNames.Since));
        Assert.Equal(2, harness.AdminEventSink.Written.Count);
    }

    [Fact]
    public async Task The_start_measures_the_queue_before_the_engine_takes_from_it_so_a_backlog_left_while_stopped_is_reported()
    {
        using AcmeServerHarness harness = Harness();
        using AcmeTestClient client = new(harness);
        await client.RegisterAsync(TestContext.Current.CancellationToken);
        await client.StartHttpChallengeAsync(DnsName, TestContext.Current.CancellationToken);

        // As if the process had been down for ten minutes and were starting again.
        harness.Clock.Advance(TimeSpan.FromMinutes(10));
        await harness.Services.GetServices<IHostedService>().OfType<ValidationEngineStartupCheck>().Single()
            .StartAsync(TestContext.Current.CancellationToken);

        AdminEvent stalled = Assert.Single(harness.AdminEventSink.Written);
        Assert.Equal(AdminEvents.ValidationChallengesOverdue.Id, stalled.Id);
        Assert.Equal("2026-03-01T12:00:00Z", stalled.Field(AdminFieldNames.Since));
        Assert.Contains(""""state":"stalled"""", await ValidationMemberAsync(harness), StringComparison.Ordinal);
    }

    [Fact]
    public async Task A_queue_that_cannot_be_read_for_longer_than_the_threshold_is_a_stall_of_its_own_and_a_single_failure_is_not()
    {
        using AcmeServerHarness harness = Harness().WithDatabaseDownAtStart();
        _ = harness.Services;

        // The start found the queue unreadable; one failure is not reported.
        await RunBackgroundCycleOnlyAsync(harness);

        Assert.Contains(""""state":"running"""", await ValidationMemberAsync(harness), StringComparison.Ordinal);
        Assert.Empty(harness.AdminEventSink.Written);
        // The measurement names a failure only alongside the stall it explains.
        Assert.Null(harness.Services.GetRequiredService<ValidationEngineMonitor>().Current!.QueueFailure);

        harness.Clock.Advance(s_threshold + TimeSpan.FromSeconds(1));
        await RunBackgroundCycleOnlyAsync(harness);

        Assert.Equal(
            """{"status":"degraded","state":"queueUnreadable","measuredAt":"2026-03-01T12:00:51Z","thresholdSeconds":50,"overdueChallenges":0,"queueUnreadableSince":"2026-03-01T12:00:00Z","detail":"The Validation queue could not be read for longer than the threshold, so no Challenge is being attempted: The database is unreachable. Check the database; Admin Event 6421 was written."}""",
            await ValidationMemberAsync(harness));
        AdminEvent unreadable = Assert.Single(harness.AdminEventSink.Written);
        Assert.Equal(AdminEvents.ValidationQueueUnreadable.Id, unreadable.Id);
        Assert.Equal("2026-03-01T12:00:00Z", unreadable.Field(AdminFieldNames.Since));
        Assert.Equal("The database is unreachable.", unreadable.Field(AdminFieldNames.Reason));

        harness.DatabaseOutage.IsDown = false;
        await RunBackgroundCycleOnlyAsync(harness);

        Assert.Equal(AdminEvents.ValidationResumed.Id, harness.AdminEventSink.Written[^1].Id);
        Assert.Contains(""""state":"running"""", await ValidationMemberAsync(harness), StringComparison.Ordinal);
    }

    [Fact]
    public async Task A_clock_set_back_while_the_queue_stays_unreadable_restarts_the_wait_where_the_set_back_was_noticed()
    {
        using AcmeServerHarness harness = Harness().WithDatabaseDownAtStart();
        _ = harness.Services;
        await RunBackgroundCycleOnlyAsync(harness);

        // The clock is set back a day, by a snapshot restore or by hand, while the queue stays
        // unreadable: it has been unreadable at least since the read that noticed the set-back, so
        // the wait restarts there, rather than once the clock has caught up with the first failure.
        harness.Clock.AdjustTime(harness.Clock.GetUtcNow().AddDays(-1));
        await RunBackgroundCycleOnlyAsync(harness);

        harness.Clock.Advance(s_threshold);
        await RunBackgroundCycleOnlyAsync(harness);

        Assert.Empty(harness.AdminEventSink.Of(AdminEvents.ValidationQueueUnreadable));

        harness.Clock.Advance(TimeSpan.FromSeconds(1));
        await RunBackgroundCycleOnlyAsync(harness);

        AdminEvent unreadable = Assert.Single(harness.AdminEventSink.Of(AdminEvents.ValidationQueueUnreadable));
        Assert.Equal("2026-02-28T12:00:00Z", unreadable.Field(AdminFieldNames.Since));
        Assert.Contains(""""queueUnreadableSince":"2026-02-28T12:00:00Z"""", await ValidationMemberAsync(harness), StringComparison.Ordinal);
    }

    [Fact]
    public async Task A_single_failed_read_while_Challenges_are_overdue_neither_raises_nor_clears_the_condition()
    {
        // Down at the start only so that the outage can be switched on later; back before the first cycle.
        using AcmeServerHarness harness = Harness().WithDatabaseDownAtStart();
        _ = harness.Services;
        harness.DatabaseOutage.IsDown = false;
        await RunBackgroundCycleOnlyAsync(harness);
        using AcmeTestClient client = new(harness);
        await client.RegisterAsync(TestContext.Current.CancellationToken);
        AcmeChallenge challenge = await client.StartHttpChallengeAsync(DnsName, TestContext.Current.CancellationToken);

        harness.Clock.Advance(s_threshold + TimeSpan.FromSeconds(1));
        await RunBackgroundCycleOnlyAsync(harness);
        Assert.Equal(AdminEvents.ValidationChallengesOverdue.Id, Assert.Single(harness.AdminEventSink.Written).Id);

        // One failed read measures nothing, so the condition is neither ended nor described afresh.
        harness.DatabaseOutage.IsDown = true;
        harness.Clock.Advance(TimeSpan.FromSeconds(1));
        await RunBackgroundCycleOnlyAsync(harness);

        Assert.Single(harness.AdminEventSink.Written);

        // The next read finds the queue again; once the engine has attempted the Challenge, the condition clears.
        harness.DatabaseOutage.IsDown = false;
        client.PublishHttpResponse(harness, DnsName, challenge);
        await harness.RunBackgroundCycleAsync(TestContext.Current.CancellationToken);
        await RunBackgroundCycleOnlyAsync(harness);

        Assert.Equal(
            [AdminEvents.ValidationChallengesOverdue.Id, AdminEvents.ValidationResumed.Id],
            harness.AdminEventSink.Written.Select(written => written.Id));
        Assert.Equal("2026-03-01T12:00:00Z", harness.AdminEventSink.Written[^1].Field(AdminFieldNames.Since));
    }

    [Fact]
    public void Before_the_first_measurement_the_member_says_so_and_is_degraded()
    {
        using AcmeServerHarness harness = Harness();

        ReadinessDocument report = ActivatorUtilities.CreateInstance<ReadinessReport>(harness.Services, new ValidationEngineMonitor()).Compose();

        Assert.Equal(HealthState.Degraded, report.Validation.Status);
        Assert.Equal(ValidationEngineStates.NotMeasured, report.Validation.State);
        Assert.Null(report.Validation.MeasuredAt);
        Assert.Equal("The Validation queue has not been measured yet; the start and every background cycle measure it.", report.Validation.Detail);
    }

    [Fact]
    public void The_threshold_follows_a_reloaded_retry_schedule()
    {
        using AcmeServerHarness harness = Harness();
        ValidationEngineCheck check = harness.Services.GetRequiredService<ValidationEngineCheck>();

        Assert.Equal(s_threshold, check.Threshold);

        harness.ReloadList("Acme:Validation:RetryDelays", "00:05:00");

        Assert.Equal(TimeSpan.FromSeconds(330), check.Threshold);
    }
}
