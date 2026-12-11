using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using TameMyCerts.Acme.Domain.Auditing;
using TameMyCerts.Acme.Domain.BackgroundWork;
using TameMyCerts.Acme.Domain.Directory;
using TameMyCerts.Acme.Domain.Tests.Fakes;
using TameMyCerts.Acme.Server.Health;
using TameMyCerts.Acme.Server.Hosting;
using TameMyCerts.Acme.Server.Tests.Fakes;
using TameMyCerts.Acme.Server.Tests.Harness;

namespace TameMyCerts.Acme.Server.Tests.Health;

/// <summary>
/// A Certification Authority whose host is up and whose service has stopped answering may hold a
/// DCOM call for as long as DCOM never fails it. Each call of a probe round therefore has a
/// deadline: a probe that misses it is recorded as not answered, the round ends without it, the
/// call is left to finish on its own, and no second call of its kind goes to that Certification
/// Authority until it has. Whatever still holds a round up shows in the Readiness Report once
/// the rounds have stopped completing.
/// </summary>
public sealed class CertificationAuthorityProbeDeadlineTests
{
    private const string Contoso = "CONTOSO-ISSUING-CA";
    private const string Fabrikam = "FABRIKAM-ISSUING-CA";

    private const string ConnectOnlyExpired =
        "The Certification Authority did not answer the Connect-Only Probe within 60 seconds; the call has been waiting since 2026-03-01 12:00:00Z.";

    private const string AdministrationExpired =
        "The administration interface did not answer within 60 seconds; the call has been waiting since 2026-03-01 12:00:00Z.";

    private static readonly TimeSpan s_patience = TimeSpan.FromSeconds(30);
    private static readonly string s_contoso = AcmeServerHarness.ConfigurationStringOf(Contoso);

    private static AcmeServerHarness Harness() =>
        new AcmeServerHarness()
            .WithCertificationAuthority(Contoso, new CertificateTemplateSpec("AcmeWebServer"))
            .WithCertificationAuthority(Fabrikam, new CertificateTemplateSpec("AcmeWebServer"));

    /// <summary>
    /// Makes Contoso's Connect-Only Probe hang until <paramref name="release"/> completes, and
    /// counts the calls that reach it.
    /// </summary>
    private static Func<int> HangContoso(AcmeServerHarness harness, TaskCompletionSource started, Task release)
    {
        int calls = 0;
        harness.CertificationAuthorityClient.WhileProbing = configurationString =>
        {
            if (configurationString != s_contoso)
            {
                return Task.CompletedTask;
            }

            Interlocked.Increment(ref calls);
            started.TrySetResult();

            return release;
        };

        return () => Volatile.Read(ref calls);
    }

    /// <summary>
    /// Moves the clock past the deadline until <paramref name="task"/> ends. More than once only
    /// when the clock moved before the call's deadline was set, which a test cannot see from
    /// outside; the time the call started, which every text names, does not depend on it.
    /// </summary>
    private static async Task<T> PastTheDeadlineAsync<T>(AcmeServerHarness harness, Task<T> task)
    {
        while (!task.IsCompleted)
        {
            harness.Clock.Advance(CertificationAuthorityReachabilityWorkUnit.CallDeadline);
            await Task.WhenAny(task, Task.Delay(100, TestContext.Current.CancellationToken));
        }

        return await task;
    }

    private static async Task WaitForAsync(Func<bool> condition)
    {
        using var timeout = CancellationTokenSource.CreateLinkedTokenSource(TestContext.Current.CancellationToken);
        timeout.CancelAfter(s_patience);

        while (!condition())
        {
            await Task.Delay(10, timeout.Token);
        }
    }

    private static string Entry(string body, string name)
    {
        int start = body.IndexOf($$"""{"name":"{{name}}",""", StringComparison.Ordinal);

        return body[start..(body.IndexOf('}', start) + 1)].Replace("\\u0027", "'", StringComparison.Ordinal);
    }

    private static CertificationAuthorityReachabilityMonitor Monitor(AcmeServerHarness harness) =>
        harness.Services.GetRequiredService<CertificationAuthorityReachabilityMonitor>();

    [Fact]
    public async Task A_Connect_Only_Probe_that_misses_its_deadline_records_that_Certification_Authority_unreachable_and_the_round_completes()
    {
        CancellationToken cancellation = TestContext.Current.CancellationToken;
        using AcmeServerHarness harness = Harness();
        TaskCompletionSource started = new(TaskCreationOptions.RunContinuationsAsynchronously);
        TaskCompletionSource never = new();
        HangContoso(harness, started, never.Task);
        _ = harness.CreateClient();

        Task<BackgroundCycleReport> round = harness.RunDiscoveryCycleAsync(cancellation);
        await started.Task.WaitAsync(s_patience, cancellation);
        BackgroundCycleReport report = await PastTheDeadlineAsync(harness, round);

        CertificationAuthorityReachabilityMonitor monitor = Monitor(harness);
        Assert.True(report.Succeeded);
        Assert.Equal(new DateTimeOffset(2026, 3, 1, 12, 0, 0, TimeSpan.Zero), monitor.LastProbedAt);
        CertificationAuthorityReachability contoso = Assert.Single(monitor.Current, outcome => outcome.Name == Contoso);
        Assert.Equal(ReachabilityAnswer.Unreachable, contoso.Answer);
        Assert.Equal(ConnectOnlyExpired, contoso.Failure);
        Assert.True(Assert.Single(monitor.Current, outcome => outcome.Name == Fabrikam).Answer is ReachabilityAnswer.Reached);
        Assert.Equal(ConnectOnlyExpired, harness.AuditSink.One(AuditEvents.CertificationAuthorityUnreachable).Field(AuditFieldNames.Reason));
        Assert.Contains(
            harness.Log.Entries,
            entry => entry.Level == LogLevel.Warning && entry.Message.StartsWith($"Certification Authority {Contoso} could not be reached.", StringComparison.Ordinal));
    }

    [Fact]
    public async Task An_Administration_Probe_that_misses_its_deadline_leaves_the_Certification_Authority_reached_with_its_administration_interface_unusable()
    {
        CancellationToken cancellation = TestContext.Current.CancellationToken;
        using AcmeServerHarness harness = new AcmeServerHarness()
            .WithCertificationAuthority(Contoso, new CertificateTemplateSpec("AcmeWebServer"))
            .WithSetting("Acme:Revocation:Enabled", "true");
        TaskCompletionSource started = new(TaskCreationOptions.RunContinuationsAsynchronously);
        TaskCompletionSource never = new();
        harness.CertificationAuthorityClient.WhileProbingAdministration = _ =>
        {
            started.TrySetResult();

            return never.Task;
        };
        _ = harness.CreateClient();

        Task<BackgroundCycleReport> round = harness.RunDiscoveryCycleAsync(cancellation);
        await started.Task.WaitAsync(s_patience, cancellation);
        await PastTheDeadlineAsync(harness, round);

        CertificationAuthorityReachability contoso = Assert.Single(Monitor(harness).Current);
        Assert.Equal(ReachabilityAnswer.Reached, contoso.Answer);
        Assert.Equal(AdministrationExpired, contoso.AdministrationFailure);
        Assert.False(contoso.AdministrationDenied);
        Assert.True(contoso.AdministrationProbed);
        Assert.Equal(AdministrationExpired, harness.AuditSink.One(AuditEvents.CertificationAuthorityAdministrationUnusable).Field(AuditFieldNames.Reason));
        Assert.Empty(harness.AuditSink.Of(AuditEvents.CertificationAuthorityUnreachable));
    }

    [Fact]
    public async Task An_Administration_Probe_still_outstanding_holds_back_only_its_own_Certification_Authoritys()
    {
        CancellationToken cancellation = TestContext.Current.CancellationToken;
        using AcmeServerHarness harness = Harness().WithSetting("Acme:Revocation:Enabled", "true");
        TaskCompletionSource started = new(TaskCreationOptions.RunContinuationsAsynchronously);
        TaskCompletionSource never = new();
        harness.CertificationAuthorityClient.WhileProbingAdministration = configurationString =>
        {
            if (configurationString != s_contoso)
            {
                return Task.CompletedTask;
            }

            started.TrySetResult();

            return never.Task;
        };
        _ = harness.CreateClient();

        Task<BackgroundCycleReport> first = harness.RunDiscoveryCycleAsync(cancellation);
        await started.Task.WaitAsync(s_patience, cancellation);
        await PastTheDeadlineAsync(harness, first);
        harness.Clock.Advance(TimeSpan.FromMinutes(1));
        await harness.RunDiscoveryCycleAsync(cancellation).WaitAsync(s_patience, cancellation);

        CertificationAuthorityReachability fabrikam = Assert.Single(Monitor(harness).Current, outcome => outcome.Name == Fabrikam);
        Assert.Null(fabrikam.AdministrationFailure);
        Assert.True(fabrikam.AdministrationProbed);
        Assert.Equal(AdministrationExpired, Assert.Single(Monitor(harness).Current, outcome => outcome.Name == Contoso).AdministrationFailure);
        Assert.Equal(
            2,
            harness.CertificationAuthorityClient.AdministrationProbes.Count(probed => probed == AcmeServerHarness.ConfigurationStringOf(Fabrikam)));
    }

    [Fact]
    public async Task An_enumeration_that_misses_its_deadline_leaves_the_previous_map_in_use_and_is_not_made_again_until_it_returns()
    {
        CancellationToken cancellation = TestContext.Current.CancellationToken;
        using AcmeServerHarness harness = Harness();
        FakeCertificationAuthorityClient certificationAuthorities = harness.CertificationAuthorityClient;
        TaskCompletionSource started = new(TaskCreationOptions.RunContinuationsAsynchronously);
        TaskCompletionSource release = new(TaskCreationOptions.RunContinuationsAsynchronously);
        certificationAuthorities.WhileRefreshing = () =>
        {
            started.TrySetResult();

            return release.Task;
        };
        _ = harness.CreateClient();

        Task<BackgroundCycleReport> round = harness.RunDiscoveryCycleAsync(cancellation);
        await started.Task.WaitAsync(s_patience, cancellation);
        await PastTheDeadlineAsync(harness, round);
        int probesInTheFirstRound = certificationAuthorities.Probes.Count;
        harness.Clock.Advance(TimeSpan.FromMinutes(1));
        await harness.RunDiscoveryCycleAsync(cancellation).WaitAsync(s_patience, cancellation);
        int refreshesWhileOutstanding = certificationAuthorities.Refreshes;

        // Once it has returned, the next round enumerates again. The abandoned call clears on a
        // thread of its own, so a round or two may still find it outstanding.
        release.SetResult();

        for (int attempt = 0; attempt < 100 && certificationAuthorities.Refreshes < 2; attempt++)
        {
            harness.Clock.Advance(TimeSpan.FromMinutes(1));
            await harness.RunDiscoveryCycleAsync(cancellation).WaitAsync(s_patience, cancellation);
            await Task.Delay(10, cancellation);
        }

        Assert.Equal(2, probesInTheFirstRound);
        Assert.All(Monitor(harness).Current, outcome => Assert.True(outcome.IsReachable));
        Assert.Equal(1, refreshesWhileOutstanding);
        Assert.Equal(2, certificationAuthorities.Refreshes);
        Assert.DoesNotContain(harness.Log.Entries, entry => entry.Message.Contains("returned after", StringComparison.Ordinal));
    }

    [Fact]
    public async Task A_hung_Certification_Authority_is_degraded_in_the_readiness_report_round_after_round_with_one_call_outstanding_and_recovers_when_it_answers()
    {
        // The end-to-end check of a Certification Authority whose service stops answering while
        // its host stays up, through the in-memory host and the Readiness Report.
        CancellationToken cancellation = TestContext.Current.CancellationToken;
        using AcmeServerHarness harness = Harness().WithSetting("Logging:LogLevel:Default", "Information");
        TaskCompletionSource started = new(TaskCreationOptions.RunContinuationsAsynchronously);
        TaskCompletionSource release = new(TaskCreationOptions.RunContinuationsAsynchronously);
        Func<int> calls = HangContoso(harness, started, release.Task);
        _ = harness.CreateClient();

        Task<BackgroundCycleReport> first = harness.RunDiscoveryCycleAsync(cancellation);
        await started.Task.WaitAsync(s_patience, cancellation);
        await PastTheDeadlineAsync(harness, first);
        string firstBody = (await AcmeTestClient.ReadinessAsync(harness, cancellation)).Body;

        // The next round, while the first call is still outstanding: no second call.
        harness.Clock.Advance(TimeSpan.FromMinutes(1));
        DateTimeOffset secondRoundAt = harness.Clock.GetUtcNow();
        await harness.RunDiscoveryCycleAsync(cancellation).WaitAsync(s_patience, cancellation);
        string secondBody = (await AcmeTestClient.ReadinessAsync(harness, cancellation)).Body;
        int callsWhileOutstanding = calls();

        // The Certification Authority answers again: the abandoned call returns, and the next
        // round probes it afresh.
        release.SetResult();
        await WaitForAsync(() => harness.Log.Entries.Any(entry => entry.Message.Contains("returned after", StringComparison.Ordinal)));
        harness.Clock.Advance(TimeSpan.FromMinutes(1));
        await harness.RunDiscoveryCycleAsync(cancellation).WaitAsync(s_patience, cancellation);
        string recoveredBody = (await AcmeTestClient.ReadinessAsync(harness, cancellation)).Body;

        string expiredEntry =
            $$"""{"name":"{{Contoso}}","status":"degraded","probedAt":"2026-03-01T12:00:00Z","detail":"The Certification Authority could not be reached: {{ConnectOnlyExpired}}"}""";
        Assert.Equal(expiredEntry, Entry(firstBody, Contoso));
        Assert.Equal("""{"name":"FABRIKAM-ISSUING-CA","status":"healthy","probedAt":"2026-03-01T12:00:00Z"}""", Entry(firstBody, Fabrikam));
        string secondProbedAt = $"\"probedAt\":\"{secondRoundAt.UtcDateTime:yyyy-MM-ddTHH:mm:ssZ}\"";
        Assert.Contains(secondProbedAt, Entry(secondBody, Contoso), StringComparison.Ordinal);
        Assert.Contains(ConnectOnlyExpired, Entry(secondBody, Contoso), StringComparison.Ordinal);
        Assert.Contains("\"status\":\"degraded\"", Entry(secondBody, Contoso), StringComparison.Ordinal);
        Assert.Contains(secondProbedAt, Entry(secondBody, Fabrikam), StringComparison.Ordinal);
        Assert.Equal(1, callsWhileOutstanding);
        Assert.Equal(2, calls());
        Assert.Contains("\"status\":\"healthy\"", Entry(recoveredBody, Contoso), StringComparison.Ordinal);
        Assert.DoesNotContain("detail", Entry(recoveredBody, Contoso), StringComparison.Ordinal);
        Assert.Single(harness.AuditSink.Of(AuditEvents.CertificationAuthorityUnreachable));
        Assert.Equal(
            "2026-03-01T12:00:00Z",
            harness.AuditSink.One(AuditEvents.CertificationAuthorityReachable).Field(AuditFieldNames.UnreachableSince));
        LogCaptureEntry returned = Assert.Single(harness.Log.Entries, entry => entry.Message.Contains("returned after", StringComparison.Ordinal));
        Assert.Equal(LogLevel.Information, returned.Level);
        Assert.Matches(
            $@"^The Connect-Only Probe to Certification Authority {Contoso} returned after \d\d:\d\d:\d\d, \d\d:\d\d:\d\d past its deadline\. Its answer is discarded; the next round probes afresh\.$",
            returned.Message);
    }

    [Fact]
    public async Task The_returned_late_line_says_how_long_the_call_blocked_and_by_how_much_it_missed_its_deadline()
    {
        CancellationToken cancellation = TestContext.Current.CancellationToken;
        using AcmeServerHarness harness = new AcmeServerHarness()
            .WithCertificationAuthority(Contoso, new CertificateTemplateSpec("AcmeWebServer"))
            .WithSetting("Acme:Revocation:Enabled", "true")
            .WithSetting("Logging:LogLevel:Default", "Information");
        TaskCompletionSource started = new(TaskCreationOptions.RunContinuationsAsynchronously);
        TaskCompletionSource release = new(TaskCreationOptions.RunContinuationsAsynchronously);
        harness.CertificationAuthorityClient.WhileProbingAdministration = _ =>
        {
            started.TrySetResult();

            return release.Task;
        };
        _ = harness.CreateClient();

        Task<BackgroundCycleReport> round = harness.RunDiscoveryCycleAsync(cancellation);
        await started.Task.WaitAsync(s_patience, cancellation);
        await PastTheDeadlineAsync(harness, round);
        TimeSpan blocked = harness.Clock.GetUtcNow() - new DateTimeOffset(2026, 3, 1, 12, 0, 0, TimeSpan.Zero) + TimeSpan.FromSeconds(75);
        harness.Clock.Advance(TimeSpan.FromSeconds(75));
        release.SetResult();
        await WaitForAsync(() => harness.Log.Entries.Any(entry => entry.Message.Contains("returned after", StringComparison.Ordinal)));

        Assert.Equal(
            $"The Administration Probe to Certification Authority {Contoso} returned after {blocked:c}, {blocked - CertificationAuthorityReachabilityWorkUnit.CallDeadline:c} past its deadline. Its answer is discarded; the next round probes afresh.",
            harness.Log.Entries.Single(entry => entry.Message.Contains("returned after", StringComparison.Ordinal)).Message);
    }

    [Fact]
    public async Task A_call_that_fails_with_a_timeout_of_its_own_is_reported_in_its_own_words_and_is_not_held_as_outstanding()
    {
        CancellationToken cancellation = TestContext.Current.CancellationToken;
        using AcmeServerHarness harness = new AcmeServerHarness()
            .WithCertificationAuthority(Contoso, new CertificateTemplateSpec("AcmeWebServer"));
        harness.CertificationAuthorityClient.ProbeFailures[s_contoso] = new TimeoutException("This operation returned because the timeout period expired.");
        _ = harness.CreateClient();

        await harness.RunDiscoveryCycleAsync(cancellation);
        harness.CertificationAuthorityClient.ProbeFailures.Clear();
        harness.Clock.Advance(TimeSpan.FromMinutes(1));
        await harness.RunDiscoveryCycleAsync(cancellation);

        Assert.Equal(
            "This operation returned because the timeout period expired.",
            harness.AuditSink.One(AuditEvents.CertificationAuthorityUnreachable).Field(AuditFieldNames.Reason));
        Assert.Equal(s_contoso, Assert.Single(harness.CertificationAuthorityClient.Probes));
        Assert.True(Assert.Single(Monitor(harness).Current).IsReachable);
        Assert.DoesNotContain(harness.Log.Entries, entry => entry.Message.Contains("returned after", StringComparison.Ordinal));
    }

    [Fact]
    public async Task Stopping_while_a_probe_waits_for_its_deadline_records_nothing()
    {
        using var stopping = CancellationTokenSource.CreateLinkedTokenSource(TestContext.Current.CancellationToken);
        using AcmeServerHarness harness = Harness();
        TaskCompletionSource started = new(TaskCreationOptions.RunContinuationsAsynchronously);
        TaskCompletionSource never = new();
        HangContoso(harness, started, never.Task);
        _ = harness.CreateClient();

        Task<BackgroundCycleReport> round = harness.RunDiscoveryCycleAsync(stopping.Token);
        await started.Task.WaitAsync(s_patience, TestContext.Current.CancellationToken);
        await stopping.CancelAsync();

        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => round.WaitAsync(s_patience, TestContext.Current.CancellationToken));
        Assert.Null(Monitor(harness).LastProbedAt);
        Assert.Empty(Monitor(harness).Current);
        Assert.Empty(harness.AuditSink.Of(AuditEvents.CertificationAuthorityUnreachable));
    }

    [Fact]
    public async Task A_discovery_cycle_held_by_a_hung_probe_completes_and_the_scheduler_runs_the_next_one()
    {
        using var stopping = CancellationTokenSource.CreateLinkedTokenSource(TestContext.Current.CancellationToken);
        using AcmeServerHarness harness = Harness();
        TaskCompletionSource started = new(TaskCreationOptions.RunContinuationsAsynchronously);
        TaskCompletionSource never = new();
        HangContoso(harness, started, never.Task);
        _ = harness.CreateClient();
        int completed = 0;

        var scheduler = Task.Run(
            () => new DiscoveryCycleScheduler(harness.Clock).RunAsync(
                async cancellationToken =>
                {
                    await harness.RunDiscoveryCycleAsync(cancellationToken);
                    Interlocked.Increment(ref completed);
                },
                stopping.Token),
            TestContext.Current.CancellationToken);
        await started.Task.WaitAsync(s_patience, TestContext.Current.CancellationToken);
        await WaitForAsync(() =>
        {
            harness.Clock.Advance(DiscoveryCycleScheduler.TickInterval);

            return Volatile.Read(ref completed) >= 2;
        });
        await stopping.CancelAsync();

        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => scheduler);
        Assert.Equal(ReachabilityAnswer.Unreachable, Assert.Single(Monitor(harness).Current, outcome => outcome.Name == Contoso).Answer);
    }

    [Fact]
    public async Task A_probe_round_older_than_three_intervals_and_three_deadlines_degrades_every_Certification_Authority_saying_so()
    {
        // Whatever holds the discovery cycle (a probe, the directory read beside it, a defect), the
        // report must not go on calling a Certification Authority healthy on an answer that old.
        // The threshold at the defaults: 3 x 1 minute + 3 x 60 seconds.
        CancellationToken cancellation = TestContext.Current.CancellationToken;
        using AcmeServerHarness harness = Harness();
        await harness.RunAllCyclesAsync(cancellation);

        harness.Clock.Advance(TimeSpan.FromMinutes(6));
        string atTheThreshold = (await AcmeTestClient.ReadinessAsync(harness, cancellation)).Body;
        harness.Clock.Advance(TimeSpan.FromTicks(1));
        string oneTickPast = (await AcmeTestClient.ReadinessAsync(harness, cancellation)).Body;
        harness.Clock.Advance(TimeSpan.FromMinutes(1));
        AcmeResponse aMinutePast = await AcmeTestClient.ReadinessAsync(harness, cancellation);

        Assert.Equal("""{"name":"CONTOSO-ISSUING-CA","status":"healthy","probedAt":"2026-03-01T12:00:00Z"}""", Entry(atTheThreshold, Contoso));
        Assert.Contains("\"status\":\"degraded\"", Entry(oneTickPast, Contoso), StringComparison.Ordinal);
        Assert.Equal(System.Net.HttpStatusCode.OK, aMinutePast.StatusCode);
        Assert.Contains(
            """"certificationAuthorities":[{"name":"CONTOSO-ISSUING-CA","status":"degraded","probedAt":"2026-03-01T12:00:00Z","detail":"No probe round has completed since 2026-03-01 12:00:00Z (00:07:00 ago, longer than 00:06:00): the discovery cycle has not finished a round since then. The answer shown is the last round's and may no longer hold."},{"name":"FABRIKAM-ISSUING-CA","status":"degraded","probedAt":"2026-03-01T12:00:00Z","detail":"No probe round has completed since 2026-03-01 12:00:00Z (00:07:00 ago, longer than 00:06:00): the discovery cycle has not finished a round since then. The answer shown is the last round's and may no longer hold."}]"""",
            aMinutePast.Body.Replace("\\u0027", "'", StringComparison.Ordinal));
    }

    [Fact]
    public async Task A_probe_round_run_before_the_clock_was_set_back_is_stale_a_full_threshold_after_it_ran()
    {
        // The round's age is measured on the monotonic clock, so a clock set back a day does not
        // keep calling the Certification Authorities healthy on the last round's answer for a day.
        CancellationToken cancellation = TestContext.Current.CancellationToken;
        SettableClock clock = new(new DateTimeOffset(2026, 3, 1, 12, 0, 0, TimeSpan.Zero));
        using AcmeServerHarness harness = Harness().WithClock(clock);
        await harness.RunAllCyclesAsync(cancellation);
        clock.Now -= TimeSpan.FromDays(1);

        clock.Now += TimeSpan.FromMinutes(6);
        string atTheThreshold = (await AcmeTestClient.ReadinessAsync(harness, cancellation)).Body;
        clock.Now += TimeSpan.FromMinutes(1);
        string aMinutePast = (await AcmeTestClient.ReadinessAsync(harness, cancellation)).Body;

        Assert.Equal("""{"name":"CONTOSO-ISSUING-CA","status":"healthy","probedAt":"2026-03-01T12:00:00Z"}""", Entry(atTheThreshold, Contoso));
        Assert.Contains(
            """{"name":"CONTOSO-ISSUING-CA","status":"degraded","probedAt":"2026-03-01T12:00:00Z","detail":"No probe round has completed since 2026-03-01 12:00:00Z (00:07:00 ago, longer than 00:06:00)""",
            Entry(aMinutePast, Contoso),
            StringComparison.Ordinal);
    }

    [Fact]
    public async Task A_stale_round_is_named_before_what_the_last_round_found()
    {
        CancellationToken cancellation = TestContext.Current.CancellationToken;
        using AcmeServerHarness harness = Harness();
        harness.CertificationAuthorityClient.ProbeFailures[s_contoso] = new InvalidOperationException("The RPC server is unavailable.");
        await harness.RunAllCyclesAsync(cancellation);

        harness.Clock.Advance(TimeSpan.FromMinutes(7));
        string body = (await AcmeTestClient.ReadinessAsync(harness, cancellation)).Body;

        Assert.Contains(
            "longer than 00:06:00): the discovery cycle has not finished a round since then. The answer shown is the last round's and may no longer hold. The Certification Authority could not be reached: The RPC server is unavailable.\"}",
            Entry(body, Contoso),
            StringComparison.Ordinal);
    }

    [Fact]
    public async Task Before_the_first_round_the_report_says_so_rather_than_calling_the_rounds_stale()
    {
        CancellationToken cancellation = TestContext.Current.CancellationToken;
        using AcmeServerHarness harness = Harness();
        harness.CertificationAuthorityClient.ProbeFailure = new OperationCanceledException();
        await harness.RunAllCyclesAsync(cancellation);
        harness.Clock.Advance(TimeSpan.FromHours(1));

        string body = (await AcmeTestClient.ReadinessAsync(harness, cancellation)).Body;

        Assert.Null(Monitor(harness).LastProbedAt);
        Assert.Equal(
            """{"name":"CONTOSO-ISSUING-CA","status":"degraded","detail":"The Certification Authority has not been probed yet; the first background cycle probes it."}""",
            Entry(body, Contoso));
    }
}
