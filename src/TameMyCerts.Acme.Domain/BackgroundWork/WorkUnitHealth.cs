namespace TameMyCerts.Acme.Domain.BackgroundWork;

/// <summary>
/// How each background and discovery work unit has fared at its recent attempts: what the
/// readiness report shows as <c>backgroundWork</c> (ADR 0028).
/// </summary>
/// <remarks>
/// <para>
/// A unit that throws is logged and retried at its next cycle, and one failed attempt is no alert:
/// a deadlock victim or a failover spanning a cycle is made good by the next. A unit is listed once
/// it has failed on <see cref="FailedAttemptsBeforeDegraded"/> consecutive attempts, and its next
/// attempt that runs and succeeds clears it. A cycle the unit was not due in
/// (<see cref="BackgroundWorkUnitRun.NotDue"/>) neither counts nor clears, so that a unit keeping
/// a schedule of its own is judged by its attempts, at its own pace.
/// </para>
/// <para>
/// Held in memory, per node: each node runs both cycles itself, so a unit failing on one node is
/// that node's defect, and a recycle starts the count afresh. Both cycles record here, and the
/// discovery units side by side, hence the lock.
/// </para>
/// </remarks>
public sealed class WorkUnitHealth(TimeProvider clock)
{
    /// <summary>
    /// How many consecutive failed attempts list a unit. Three, the way the staleness thresholds
    /// are derived: one failed attempt is made good by the next, a fault that persists is not.
    /// </summary>
    public const int FailedAttemptsBeforeDegraded = 3;

    private readonly Lock _lock = new();
    private readonly Dictionary<(string Cycle, string WorkUnit), FailingWorkUnit> _failing = [];

    /// <summary>
    /// The units that have failed on at least <see cref="FailedAttemptsBeforeDegraded"/> consecutive
    /// attempts, ordered by name and then by cycle; empty while none has.
    /// </summary>
    public IReadOnlyList<FailingWorkUnit> Failing
    {
        get
        {
            lock (_lock)
            {
                return
                [
                    .. _failing.Values
                        .Where(unit => unit.ConsecutiveFailures >= FailedAttemptsBeforeDegraded)
                        .OrderBy(unit => unit.WorkUnit, StringComparer.Ordinal)
                        .ThenBy(unit => unit.Cycle, StringComparer.Ordinal),
                ];
            }
        }
    }

    /// <summary>Records how a unit fared in one cycle.</summary>
    /// <param name="cycle">The cycle that ran it: <c>background</c> or <c>discovery</c>.</param>
    /// <param name="outcome">What the unit did.</param>
    public void Record(string cycle, BackgroundWorkUnitOutcome outcome)
    {
        if (!outcome.Ran)
        {
            return;
        }

        (string, string) key = (cycle, outcome.Name);

        lock (_lock)
        {
            if (outcome.Failure is not string failure)
            {
                _failing.Remove(key);

                return;
            }

            DateTimeOffset now = clock.GetUtcNow();

            _failing[key] = _failing.TryGetValue(key, out FailingWorkUnit? previous)
                ? previous with { ConsecutiveFailures = previous.ConsecutiveFailures + 1, LastFailedAt = now, LastFailure = failure }
                : new FailingWorkUnit(outcome.Name, cycle, 1, now, now, failure);
        }
    }
}

/// <summary>A work unit whose recent attempts have failed, one after the other.</summary>
/// <param name="WorkUnit">The unit's <see cref="IBackgroundWorkUnit.Name"/>.</param>
/// <param name="Cycle">The cycle that runs it: <c>background</c> or <c>discovery</c>.</param>
/// <param name="ConsecutiveFailures">How many attempts in a row have failed.</param>
/// <param name="FailingSince">When the first of them failed.</param>
/// <param name="LastFailedAt">When the last of them failed.</param>
/// <param name="LastFailure">The message of what the last of them threw.</param>
public sealed record FailingWorkUnit(
    string WorkUnit,
    string Cycle,
    int ConsecutiveFailures,
    DateTimeOffset FailingSince,
    DateTimeOffset LastFailedAt,
    string LastFailure);
