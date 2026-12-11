using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Time.Testing;
using TameMyCerts.Acme.Domain.Auditing;
using TameMyCerts.Acme.Domain.BackgroundWork;
using TameMyCerts.Acme.Domain.Tests.Fakes;

namespace TameMyCerts.Acme.Domain.Tests.BackgroundWork;

public sealed class DiscoveryCycleTests
{
    private readonly WorkUnitHealth _health = new(new FakeTimeProvider());

    private DiscoveryCycle Cycle(CorrelationContext correlation, params IDiscoveryWorkUnit[] workUnits) =>
        new(workUnits, correlation, _health, NullLogger<DiscoveryCycle>.Instance);

    private DiscoveryCycle Cycle(params IDiscoveryWorkUnit[] workUnits) =>
        Cycle(new CorrelationContext(NullLogger<CorrelationContext>.Instance), workUnits);

    [Fact]
    public async Task Reports_success_when_there_is_nothing_to_do()
    {
        BackgroundCycleReport report = await Cycle().RunOnceAsync(TestContext.Current.CancellationToken);

        Assert.True(report.Succeeded);
        Assert.Empty(report.Outcomes);
    }

    [Fact]
    public async Task Runs_every_unit_while_another_is_still_blocked()
    {
        TaskCompletionSource release = new(TaskCreationOptions.RunContinuationsAsynchronously);
        TaskCompletionSource secondRan = new(TaskCreationOptions.RunContinuationsAsynchronously);
        StubUnit blocked = new("blocked") { Wait = release.Task };
        StubUnit second = new("second") { OnRun = () => secondRan.SetResult() };

        Task<BackgroundCycleReport> cycle = Cycle(blocked, second).RunOnceAsync(TestContext.Current.CancellationToken);
        await secondRan.Task.WaitAsync(TimeSpan.FromSeconds(30), TestContext.Current.CancellationToken);

        Assert.False(cycle.IsCompleted);

        release.SetResult();
        BackgroundCycleReport report = await cycle;

        Assert.True(report.Succeeded);
        Assert.Equal(["blocked", "second"], report.Outcomes.Select(outcome => outcome.Name));
    }

    [Fact]
    public async Task Starts_every_unit_even_when_one_blocks_before_its_first_await()
    {
        using ManualResetEventSlim secondStarted = new();
        bool blockedSawSecond = false;
        StubUnit blocking = new("blocking") { OnRun = () => blockedSawSecond = secondStarted.Wait(TimeSpan.FromSeconds(10)) };
        StubUnit second = new("second") { OnRun = secondStarted.Set };

        await Cycle(blocking, second).RunOnceAsync(TestContext.Current.CancellationToken);

        Assert.True(blockedSawSecond);
    }

    [Fact]
    public async Task Tells_the_Diagnostic_Log_which_unit_failed()
    {
        RecordingLogger<DiscoveryCycle> logger = new();
        StubUnit failing = new("failing") { Failure = new InvalidOperationException("the read broke") };

        await new DiscoveryCycle([failing], new CorrelationContext(NullLogger<CorrelationContext>.Instance), _health, logger)
            .RunOnceAsync(TestContext.Current.CancellationToken);

        Assert.Equal([(LogLevel.Error, "Discovery work unit failing failed.")], logger.Entries);
    }

    [Fact]
    public async Task Records_a_failing_unit_and_lets_the_others_finish()
    {
        StubUnit failing = new("failing") { Failure = new InvalidOperationException("the read broke") };
        StubUnit healthy = new("healthy");

        BackgroundCycleReport report = await Cycle(failing, healthy).RunOnceAsync(TestContext.Current.CancellationToken);

        Assert.False(report.Succeeded);
        Assert.Equal("the read broke", report.Outcomes[0].Failure);
        Assert.True(report.Outcomes[1].Succeeded);
        Assert.Equal(1, healthy.Runs);
    }

    [Fact]
    public async Task Propagates_cancellation_rather_than_recording_it_as_a_failure()
    {
        using CancellationTokenSource cancellation = new();
        StubUnit cancelling = new("cancelling") { OnRun = cancellation.Cancel, Failure = new OperationCanceledException(cancellation.Token) };

        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => Cycle(cancelling).RunOnceAsync(cancellation.Token));
    }

    [Fact]
    public async Task Starts_no_unit_once_cancellation_is_requested()
    {
        using CancellationTokenSource cancellation = new();
        await cancellation.CancelAsync();
        StubUnit never = new("never");

        await Assert.ThrowsAsync<OperationCanceledException>(() => Cycle(never).RunOnceAsync(cancellation.Token));

        Assert.Equal(0, never.Runs);
    }

    [Fact]
    public async Task Each_unit_runs_under_a_correlation_identifier_of_its_own()
    {
        CorrelationContext correlation = new(NullLogger<CorrelationContext>.Instance);
        List<string> seen = [];
        StubUnit first = new("first") { OnRun = () => Record(seen, correlation) };
        StubUnit second = new("second") { OnRun = () => Record(seen, correlation) };

        await Cycle(correlation, first, second).RunOnceAsync(TestContext.Current.CancellationToken);

        Assert.Equal(2, seen.Count);
        Assert.All(seen, id => Assert.Matches("^[0-9a-f]{16}$", id));
        Assert.NotEqual(seen[0], seen[1]);
        Assert.Equal("-", correlation.Current);
    }

    [Fact]
    public async Task Records_a_failing_unit_under_the_discovery_cycle()
    {
        StubUnit failing = new("failing") { Failure = new InvalidOperationException("the read broke") };
        DiscoveryCycle cycle = Cycle(failing, new StubUnit("healthy"));

        for (int attempt = 0; attempt < WorkUnitHealth.FailedAttemptsBeforeDegraded; attempt++)
        {
            await cycle.RunOnceAsync(TestContext.Current.CancellationToken);
        }

        FailingWorkUnit listed = Assert.Single(_health.Failing);
        Assert.Equal(("failing", "discovery", 3, "the read broke"), (listed.WorkUnit, listed.Cycle, listed.ConsecutiveFailures, listed.LastFailure));
        Assert.Equal("discovery", DiscoveryCycle.CycleName);
    }

    [Fact]
    public async Task Reports_a_unit_that_was_not_due_as_not_run_and_a_failing_one_as_run()
    {
        StubUnit notDue = new("not due") { Run = BackgroundWorkUnitRun.NotDue };
        StubUnit ran = new("ran");
        StubUnit failing = new("failing") { Failure = new InvalidOperationException("the read broke") };

        BackgroundCycleReport report = await Cycle(notDue, ran, failing).RunOnceAsync(TestContext.Current.CancellationToken);

        Assert.Equal([false, true, true], report.Outcomes.Select(outcome => outcome.Ran));
        Assert.True(report.Outcomes[0].Succeeded);
    }

    [Fact]
    public async Task Records_a_cycle_the_unit_was_not_due_in_as_neither_failure_nor_success()
    {
        StubUnit unit = new("scheduled") { Failure = new InvalidOperationException("the read broke") };
        StubUnit resting = new("scheduled") { Run = BackgroundWorkUnitRun.NotDue };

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
        StubUnit failing = new("unit") { Failure = new InvalidOperationException("the read broke") };
        await Cycle(failing).RunOnceAsync(TestContext.Current.CancellationToken);
        await Cycle(failing).RunOnceAsync(TestContext.Current.CancellationToken);
        using CancellationTokenSource cancellation = new();
        StubUnit cancelling = new("unit") { OnRun = cancellation.Cancel, Failure = new OperationCanceledException(cancellation.Token) };

        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => Cycle(cancelling).RunOnceAsync(cancellation.Token));

        // A third failure would have listed it.
        Assert.Empty(_health.Failing);
    }

    private static void Record(List<string> seen, CorrelationContext correlation)
    {
        lock (seen)
        {
            seen.Add(correlation.Current);
        }
    }

    private sealed class StubUnit(string name) : IDiscoveryWorkUnit
    {
        private int _runs;

        public string Name => name;

        public int Runs => _runs;

        public Action? OnRun { get; init; }

        public Exception? Failure { get; init; }

        public Task? Wait { get; init; }

        public BackgroundWorkUnitRun Run { get; init; } = BackgroundWorkUnitRun.Ran;

        public async Task<BackgroundWorkUnitRun> RunAsync(CancellationToken cancellationToken)
        {
            Interlocked.Increment(ref _runs);
            OnRun?.Invoke();

            if (Wait is not null)
            {
                await Wait;
            }

            if (Failure is not null)
            {
                throw Failure;
            }

            return Run;
        }
    }
}
