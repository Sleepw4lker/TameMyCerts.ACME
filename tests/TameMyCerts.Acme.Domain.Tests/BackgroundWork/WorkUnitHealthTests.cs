using Microsoft.Extensions.Time.Testing;
using TameMyCerts.Acme.Domain.BackgroundWork;

namespace TameMyCerts.Acme.Domain.Tests.BackgroundWork;

/// <summary>
/// A work unit is listed once it has failed on three consecutive attempts, and cleared by the next
/// attempt that succeeds; a cycle it was not due in neither counts nor clears.
/// </summary>
public sealed class WorkUnitHealthTests
{
    private readonly FakeTimeProvider _clock = new(new DateTimeOffset(2026, 3, 1, 12, 0, 0, TimeSpan.Zero));

    private static BackgroundWorkUnitOutcome Failed(string name, string failure) => new(name, Ran: true, failure);

    private static BackgroundWorkUnitOutcome Succeeded(string name) => new(name, Ran: true, Failure: null);

    private static BackgroundWorkUnitOutcome NotDue(string name) => new(name, Ran: false, Failure: null);

    [Fact]
    public void Lists_nothing_before_anything_has_run()
    {
        Assert.Empty(new WorkUnitHealth(_clock).Failing);
    }

    [Fact]
    public void Lists_a_unit_at_its_third_consecutive_failure_with_when_it_started_and_how_it_last_failed()
    {
        WorkUnitHealth health = new(_clock);
        DateTimeOffset first = _clock.GetUtcNow();

        health.Record("background", Failed("Retention", "first"));
        _clock.Advance(TimeSpan.FromSeconds(30));
        health.Record("background", Failed("Retention", "second"));

        Assert.Empty(health.Failing);

        _clock.Advance(TimeSpan.FromSeconds(30));
        health.Record("background", Failed("Retention", "third"));

        Assert.Equal(
            [new FailingWorkUnit("Retention", "background", 3, first, _clock.GetUtcNow(), "third")],
            health.Failing);
        Assert.Equal(3, WorkUnitHealth.FailedAttemptsBeforeDegraded);
    }

    [Fact]
    public void Goes_on_counting_past_the_threshold()
    {
        WorkUnitHealth health = new(_clock);

        for (int attempt = 0; attempt < 5; attempt++)
        {
            health.Record("background", Failed("Retention", "broken"));
        }

        Assert.Equal(5, Assert.Single(health.Failing).ConsecutiveFailures);
    }

    [Fact]
    public void An_attempt_that_runs_and_succeeds_clears_the_unit()
    {
        WorkUnitHealth health = new(_clock);

        for (int attempt = 0; attempt < 3; attempt++)
        {
            health.Record("background", Failed("Retention", "broken"));
        }

        health.Record("background", Succeeded("Retention"));

        Assert.Empty(health.Failing);

        // The count starts afresh: two more failures are not three.
        health.Record("background", Failed("Retention", "broken"));
        health.Record("background", Failed("Retention", "broken"));

        Assert.Empty(health.Failing);
    }

    [Fact]
    public void A_cycle_the_unit_was_not_due_in_neither_counts_nor_clears()
    {
        WorkUnitHealth health = new(_clock);

        health.Record("background", Failed("Diagnostic Log retention", "broken"));
        health.Record("background", NotDue("Diagnostic Log retention"));
        health.Record("background", Failed("Diagnostic Log retention", "broken"));
        health.Record("background", NotDue("Diagnostic Log retention"));

        Assert.Empty(health.Failing);

        health.Record("background", Failed("Diagnostic Log retention", "broken"));
        health.Record("background", NotDue("Diagnostic Log retention"));

        Assert.Equal(3, Assert.Single(health.Failing).ConsecutiveFailures);
    }

    [Fact]
    public void Counts_each_unit_on_its_own()
    {
        WorkUnitHealth health = new(_clock);

        health.Record("background", Failed("Retention", "broken"));
        health.Record("background", Failed("Orphaned submissions", "broken"));
        health.Record("background", Failed("Retention", "broken"));
        health.Record("background", Succeeded("Orphaned submissions"));
        health.Record("background", Failed("Retention", "broken"));
        health.Record("background", Failed("Orphaned submissions", "broken"));

        Assert.Equal("Retention", Assert.Single(health.Failing).WorkUnit);
    }

    [Fact]
    public void Counts_a_name_in_each_cycle_on_its_own()
    {
        WorkUnitHealth health = new(_clock);

        health.Record("background", Failed("same", "broken"));
        health.Record("discovery", Failed("same", "broken"));
        health.Record("background", Failed("same", "broken"));
        health.Record("discovery", Succeeded("same"));
        health.Record("background", Failed("same", "broken"));

        Assert.Equal("background", Assert.Single(health.Failing).Cycle);
    }

    [Fact]
    public void Lists_the_units_by_name_and_then_by_cycle()
    {
        WorkUnitHealth health = new(_clock);

        for (int attempt = 0; attempt < 3; attempt++)
        {
            health.Record("discovery", Failed("b", "broken"));
            health.Record("discovery", Failed("a", "broken"));
            health.Record("background", Failed("b", "broken"));
            health.Record("background", Failed("C", "broken"));
        }

        Assert.Equal(
            [("C", "background"), ("a", "discovery"), ("b", "background"), ("b", "discovery")],
            health.Failing.Select(unit => (unit.WorkUnit, unit.Cycle)));
    }
}
