using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Time.Testing;
using TameMyCerts.Acme.Domain.Administration;
using TameMyCerts.Acme.Domain.Auditing;
using TameMyCerts.Acme.Domain.BackgroundWork;
using TameMyCerts.Acme.Domain.Tests.Fakes;

namespace TameMyCerts.Acme.Domain.Tests.BackgroundWork;

public sealed class BackgroundCycleTests
{
    private readonly WorkUnitHealth _health = new(new FakeTimeProvider());
    private readonly FakeTimeProvider _clock = new(new DateTimeOffset(2026, 12, 5, 8, 0, 0, TimeSpan.Zero));
    private readonly FakeAdminEventSink _admin = new();
    private readonly DatabaseBusyMonitor _databaseBusy;

    public BackgroundCycleTests()
    {
        // A TimeoutException stands in for a busy database: the classification is the persistence layer's.
        _databaseBusy = new DatabaseBusyMonitor(
            new AdminConditionTrackers(new AdminEventFloodControl(_admin, _clock, NullLogger<AdminEventFloodControl>.Instance), _clock),
            new CorrelationContext(NullLogger<CorrelationContext>.Instance),
            exception => exception is TimeoutException ? exception.Message : null);
    }

    private readonly FakeWorkUnitLock _lock = new();

    private BackgroundCycle Cycle(params IBackgroundWorkUnit[] workUnits) =>
        new(new UnitScopes(workUnits, _lock), new CorrelationContext(NullLogger<CorrelationContext>.Instance), _health, _databaseBusy, NullLogger<BackgroundCycle>.Instance);

    [Fact]
    public async Task Reports_success_when_there_is_nothing_to_do()
    {
        BackgroundCycleReport report = await Cycle().RunOnceAsync(TestContext.Current.CancellationToken);

        Assert.True(report.Succeeded);
        Assert.Empty(report.Outcomes);
    }

    [Fact]
    public async Task Runs_every_registered_work_unit_once()
    {
        StubWorkUnit first = new("first");
        StubWorkUnit second = new("second");

        BackgroundCycleReport report = await Cycle(first, second).RunOnceAsync(TestContext.Current.CancellationToken);

        Assert.Equal(1, first.Runs);
        Assert.Equal(1, second.Runs);
        Assert.True(report.Succeeded);
        Assert.Equal(["first", "second"], report.Outcomes.Select(outcome => outcome.Name));
    }

    [Fact]
    public async Task Continues_past_a_failing_work_unit_and_reports_the_failure()
    {
        StubWorkUnit failing = new("failing") { Failure = new InvalidOperationException("the sweep broke") };
        StubWorkUnit healthy = new("healthy");

        BackgroundCycleReport report = await Cycle(failing, healthy).RunOnceAsync(TestContext.Current.CancellationToken);

        Assert.False(report.Succeeded);
        Assert.Equal("the sweep broke", report.Outcomes[0].Failure);
        Assert.False(report.Outcomes[0].Succeeded);
        Assert.Equal(1, healthy.Runs);
        Assert.True(report.Outcomes[1].Succeeded);
    }

    [Fact]
    public async Task Propagates_cancellation_rather_than_recording_it_as_a_failure()
    {
        using CancellationTokenSource cancellation = new();
        StubWorkUnit cancelling = new("cancelling") { OnRun = cancellation.Cancel };

        await Assert.ThrowsAsync<OperationCanceledException>(
            () => Cycle(cancelling, new StubWorkUnit("never")).RunOnceAsync(cancellation.Token));
    }

    [Fact]
    public async Task Propagates_a_cancellation_during_the_last_work_unit_rather_than_reporting_the_cycle()
    {
        using CancellationTokenSource cancellation = new();
        StubWorkUnit cancelling = new("cancelling") { OnRun = cancellation.Cancel };

        await Assert.ThrowsAsync<OperationCanceledException>(() => Cycle(cancelling).RunOnceAsync(cancellation.Token));
    }

    [Fact]
    public async Task A_work_unit_failing_on_a_busy_database_for_minutes_raises_Admin_Event_6206()
    {
        StubWorkUnit busy = new("busy") { Failure = new TimeoutException("a lock request timed out") };
        StubWorkUnit broken = new("broken") { Failure = new InvalidOperationException("a defect") };

        for (int minute = 0; minute <= 2; minute++)
        {
            await Cycle(busy, broken).RunOnceAsync(TestContext.Current.CancellationToken);
            _clock.Advance(TimeSpan.FromMinutes(1));
        }

        AdminEvent raised = Assert.Single(_admin.Written);
        Assert.Equal(AdminEvents.DatabaseBusy.Id, raised.Id);

        // Only the busy unit's failures are counted.
        Assert.Equal("3", raised.Field(AdminFieldNames.Occurrences));
        Assert.Equal("a lock request timed out", raised.Field(AdminFieldNames.Reason));
    }

    [Fact]
    public async Task Tells_the_Diagnostic_Log_which_work_unit_failed()
    {
        RecordingLogger<BackgroundCycle> logger = new();
        StubWorkUnit failing = new("failing") { Failure = new InvalidOperationException("the sweep broke") };

        await new BackgroundCycle(new UnitScopes([failing]), new CorrelationContext(NullLogger<CorrelationContext>.Instance), _health, _databaseBusy, logger)
            .RunOnceAsync(TestContext.Current.CancellationToken);

        Assert.Equal([(LogLevel.Error, "Background work unit failing failed.")], logger.Entries);
    }

    [Fact]
    public async Task Does_not_start_a_work_unit_once_cancellation_is_requested()
    {
        using CancellationTokenSource cancellation = new();
        await cancellation.CancelAsync();
        StubWorkUnit never = new("never");

        await Assert.ThrowsAsync<OperationCanceledException>(() => Cycle(never).RunOnceAsync(cancellation.Token));

        Assert.Equal(0, never.Runs);
    }

    [Fact]
    public async Task Each_work_unit_runs_under_a_correlation_identifier_of_its_own()
    {
        // Validation and cleanup have no request to borrow one from, and that is where correlation
        // matters most, because no client is watching.
        CorrelationContext correlation = new(NullLogger<CorrelationContext>.Instance);
        List<string> seen = [];
        StubWorkUnit first = new("first") { OnRun = () => seen.Add(correlation.Current) };
        StubWorkUnit second = new("second") { OnRun = () => seen.Add(correlation.Current) };

        await new BackgroundCycle(new UnitScopes([first, second]), correlation, _health, _databaseBusy, NullLogger<BackgroundCycle>.Instance)
            .RunOnceAsync(TestContext.Current.CancellationToken);

        Assert.Equal(2, seen.Count);
        Assert.All(seen, id => Assert.Matches("^[0-9a-f]{16}$", id));
        Assert.NotEqual(seen[0], seen[1]);
        Assert.Equal("-", correlation.Current);
    }

    [Fact]
    public async Task Resolves_each_work_unit_in_a_scope_of_its_own_and_ends_it_after_the_unit()
    {
        List<(UnitScopes.Scope Scope, bool EndedWhileRunning)> ranIn = [];
        UnitScopes scopes = null!;
        Action record = () => ranIn.Add((scopes.Scopes[^1], scopes.Scopes[^1].IsDisposed));
        scopes = new([new StubWorkUnit("first") { OnRun = record }, new StubWorkUnit("second") { OnRun = record }]);

        await new BackgroundCycle(scopes, new CorrelationContext(NullLogger<CorrelationContext>.Instance), _health, _databaseBusy, NullLogger<BackgroundCycle>.Instance)
            .RunOnceAsync(TestContext.Current.CancellationToken);

        Assert.Equal(2, ranIn.Count);
        Assert.NotSame(ranIn[0].Scope, ranIn[1].Scope);
        Assert.All(ranIn, ran => Assert.False(ran.EndedWhileRunning));
        Assert.All(scopes.Scopes, scope => Assert.True(scope.IsDisposed));
    }

    [Fact]
    public async Task Records_a_failing_work_unit_under_the_background_cycle()
    {
        StubWorkUnit failing = new("failing") { Failure = new InvalidOperationException("the sweep broke") };
        BackgroundCycle cycle = Cycle(failing, new StubWorkUnit("healthy"));

        for (int attempt = 0; attempt < WorkUnitHealth.FailedAttemptsBeforeDegraded; attempt++)
        {
            await cycle.RunOnceAsync(TestContext.Current.CancellationToken);
        }

        FailingWorkUnit listed = Assert.Single(_health.Failing);
        Assert.Equal(("failing", "background", 3, "the sweep broke"), (listed.WorkUnit, listed.Cycle, listed.ConsecutiveFailures, listed.LastFailure));
        Assert.Equal("background", BackgroundCycle.CycleName);
    }

    [Fact]
    public async Task Reports_a_unit_that_was_not_due_as_not_run_and_a_failing_one_as_run()
    {
        StubWorkUnit notDue = new("not due") { Run = BackgroundWorkUnitRun.NotDue };
        StubWorkUnit ran = new("ran");
        StubWorkUnit failing = new("failing") { Failure = new InvalidOperationException("the sweep broke") };

        BackgroundCycleReport report = await Cycle(notDue, ran, failing).RunOnceAsync(TestContext.Current.CancellationToken);

        Assert.Equal([false, true, true], report.Outcomes.Select(outcome => outcome.Ran));
        Assert.True(report.Outcomes[0].Succeeded);
    }

    [Fact]
    public async Task Records_a_cycle_the_unit_was_not_due_in_as_neither_failure_nor_success()
    {
        StubWorkUnit unit = new("scheduled") { Failure = new InvalidOperationException("the sweep broke") };
        StubWorkUnit resting = new("scheduled") { Run = BackgroundWorkUnitRun.NotDue };

        await Cycle(unit).RunOnceAsync(TestContext.Current.CancellationToken);
        await Cycle(resting).RunOnceAsync(TestContext.Current.CancellationToken);
        await Cycle(unit).RunOnceAsync(TestContext.Current.CancellationToken);
        await Cycle(resting).RunOnceAsync(TestContext.Current.CancellationToken);
        await Cycle(unit).RunOnceAsync(TestContext.Current.CancellationToken);

        Assert.Equal(3, Assert.Single(_health.Failing).ConsecutiveFailures);
    }

    [Fact]
    public async Task Records_nothing_for_a_unit_whose_cycle_is_cancelled()
    {
        StubWorkUnit failing = new("unit") { Failure = new InvalidOperationException("the sweep broke") };
        await Cycle(failing).RunOnceAsync(TestContext.Current.CancellationToken);
        await Cycle(failing).RunOnceAsync(TestContext.Current.CancellationToken);
        using CancellationTokenSource cancellation = new();
        StubWorkUnit cancelling = new("unit") { OnRun = cancellation.Cancel };

        await Assert.ThrowsAsync<OperationCanceledException>(() => Cycle(cancelling).RunOnceAsync(cancellation.Token));

        // A third failure would have listed it.
        Assert.Empty(_health.Failing);
    }

    [Fact]
    public async Task Two_nodes_sharing_one_lock_run_a_farm_exclusive_unit_once_per_cycle_between_them()
    {
        // The first node's run is held open while the second node's cycle runs, as when both
        // start their cycles within the same moment.
        using SemaphoreSlim started = new(0);
        using SemaphoreSlim release = new(0);
        int runs = 0;
        GatedExclusiveWorkUnit sweep = new("Retention", async cancellationToken =>
        {
            // Only the first run waits, so that a second run fails the test rather than hanging it.
            if (Interlocked.Increment(ref runs) == 1)
            {
                started.Release();
                await release.WaitAsync(cancellationToken);
            }
        });

        Task<BackgroundCycleReport> first = Cycle(sweep).RunOnceAsync(TestContext.Current.CancellationToken);
        await started.WaitAsync(TestContext.Current.CancellationToken);

        BackgroundCycleReport second = await Cycle(sweep).RunOnceAsync(TestContext.Current.CancellationToken);
        release.Release();
        BackgroundCycleReport firstReport = await first;

        Assert.Equal(1, runs);
        Assert.True(Assert.Single(firstReport.Outcomes).Ran);
        BackgroundWorkUnitOutcome satOut = Assert.Single(second.Outcomes);
        Assert.False(satOut.Ran);
        Assert.True(satOut.Succeeded);
        Assert.Equal(["TameMyCerts.Acme.Retention"], _lock.Requested.Distinct());
        Assert.Empty(_lock.Held);
    }

    [Fact]
    public async Task A_farm_exclusive_unit_runs_again_once_the_other_node_has_released_its_lock()
    {
        int runs = 0;
        GatedExclusiveWorkUnit sweep = new("Retention", _ =>
        {
            runs++;

            return Task.CompletedTask;
        });

        await Cycle(sweep).RunOnceAsync(TestContext.Current.CancellationToken);
        await Cycle(sweep).RunOnceAsync(TestContext.Current.CancellationToken);

        Assert.Equal(2, runs);
        Assert.Empty(_lock.Held);
    }

    [Fact]
    public async Task A_farm_exclusive_unit_that_throws_releases_its_lock_and_is_recorded_as_failed()
    {
        GatedExclusiveWorkUnit sweep = new("Retention", _ => throw new InvalidOperationException("the sweep broke"));

        BackgroundCycleReport report = await Cycle(sweep).RunOnceAsync(TestContext.Current.CancellationToken);

        Assert.Equal("the sweep broke", Assert.Single(report.Outcomes).Failure);
        Assert.Empty(_lock.Held);
    }

    [Fact]
    public async Task A_lock_that_cannot_be_asked_for_fails_the_farm_exclusive_unit_without_running_it()
    {
        int runs = 0;
        GatedExclusiveWorkUnit sweep = new("Retention", _ =>
        {
            runs++;

            return Task.CompletedTask;
        });
        _lock.Failure = new InvalidOperationException("the database is unreachable");

        BackgroundCycleReport report = await Cycle(sweep, new StubWorkUnit("per node")).RunOnceAsync(TestContext.Current.CancellationToken);

        Assert.Equal(0, runs);
        Assert.Equal("the database is unreachable", report.Outcomes[0].Failure);
        Assert.True(report.Outcomes[0].Ran);
        Assert.True(report.Outcomes[1].Succeeded);
    }

    [Fact]
    public async Task A_unit_that_is_not_farm_exclusive_runs_without_asking_for_the_lock()
    {
        StubWorkUnit perNode = new("per node");
        _lock.HoldElsewhere("TameMyCerts.Acme.per node");

        await Cycle(perNode).RunOnceAsync(TestContext.Current.CancellationToken);

        Assert.Equal(1, perNode.Runs);
        Assert.Empty(_lock.Requested);
    }

    /// <summary>Stands in for the dependency injection container: every scope hands out the same units.</summary>
    private sealed class UnitScopes(IBackgroundWorkUnit[] units, IWorkUnitLock? workUnitLock = null) : IServiceScopeFactory
    {
        public IBackgroundWorkUnit[] Units { get; } = units;

        public IWorkUnitLock? Lock { get; } = workUnitLock;

        public List<Scope> Scopes { get; } = [];

        public IServiceScope CreateScope()
        {
            Scope scope = new(this);
            Scopes.Add(scope);

            return scope;
        }

        public sealed class Scope(UnitScopes owner) : IServiceScope, IServiceProvider
        {
            public IServiceProvider ServiceProvider => this;

            public object? GetService(Type serviceType) =>
                serviceType == typeof(IEnumerable<IBackgroundWorkUnit>) ? owner.Units
                : serviceType == typeof(IWorkUnitLock) ? owner.Lock
                : null;

            public bool IsDisposed { get; private set; }

            public void Dispose() => IsDisposed = true;
        }
    }

    private sealed class StubWorkUnit(string name) : IBackgroundWorkUnit
    {
        public string Name { get; } = name;

        public int Runs { get; private set; }

        public Exception? Failure { get; init; }

        public Action? OnRun { get; init; }

        public BackgroundWorkUnitRun Run { get; init; } = BackgroundWorkUnitRun.Ran;

        public Task<BackgroundWorkUnitRun> RunAsync(CancellationToken cancellationToken)
        {
            Runs++;
            OnRun?.Invoke();
            cancellationToken.ThrowIfCancellationRequested();

            return Failure is null ? Task.FromResult(Run) : Task.FromException<BackgroundWorkUnitRun>(Failure);
        }
    }

    private sealed class GatedExclusiveWorkUnit(string name, Func<CancellationToken, Task> work) : IFarmExclusiveWorkUnit
    {
        public string Name { get; } = name;

        public async Task<BackgroundWorkUnitRun> RunAsync(CancellationToken cancellationToken)
        {
            await work(cancellationToken);

            return BackgroundWorkUnitRun.Ran;
        }
    }
}
