using TameMyCerts.Acme.Domain.Auditing;

namespace TameMyCerts.Acme.Domain.Administration;

/// <summary>
/// Raises Admin Event 6206 when requests, Validation attempts or background work keep failing on a
/// busy database (deadlocks, lock or command timeouts, a connection pool with nothing free), and
/// clears it with 6207 once a minute passes without such a failure (ADR 0009, ADR 0119).
/// </summary>
/// <remarks>
/// <para>
/// One busy failure is no condition: the request is answered 503 with <c>Retry-After</c>, the client
/// comes back, and a deadlock or a lock held for a moment is normal on a database that works. Busy
/// failures in each of <see cref="MinutesInARow"/> clock minutes in a row are: blocking, or more load
/// than the pool or the instance takes, for an administrator to look at. A whole clock minute without
/// one ends the run, and clears the condition. Counting by clock minute rather than by the span
/// between two failures keeps a client that comes back after the 60 seconds of <c>Retry-After</c>
/// in the run. It is a condition of the environment,
/// whoever's request found it, so it is one condition for the ACME Server, separate from 6201, which
/// says the database cannot be reached at all.
/// </para>
/// <para>
/// What counts as busy is the persistence layer's to say, which is why the classification is handed
/// in. The condition is judged at every busy failure, and measured each background cycle by the
/// condition trackers' tick (<see cref="AdminConditionTrackers.Tick"/>), so that it clears within a
/// cycle of a quiet minute. Held in memory per node, like the other aggregate conditions: each
/// node's requests find the database busy for themselves.
/// </para>
/// </remarks>
public sealed class DatabaseBusyMonitor
{
    /// <summary>The key of the condition of 6206 and 6207.</summary>
    public const string Condition = nameof(AdminEvents.DatabaseBusy);

    /// <summary>How many clock minutes in a row must each have a busy failure before they are the condition.</summary>
    public const int MinutesInARow = 3;

    private readonly AdminConditionTracker _tracker;
    private readonly CorrelationContext _correlation;
    private readonly Func<Exception, string?> _busyReason;

    /// <summary>Creates the monitor; one for the process.</summary>
    /// <param name="conditions">Keeps the run of busy failures and its condition.</param>
    /// <param name="correlation">The correlation ID of the failure that writes the event.</param>
    /// <param name="busyReason">What made the database busy, in words, when the exception is a busy database; null otherwise.</param>
    public DatabaseBusyMonitor(AdminConditionTrackers conditions, CorrelationContext correlation, Func<Exception, string?> busyReason)
    {
        _tracker = conditions.Track(
            AdminConditionPolicy.RunOfClockPeriods(TimeSpan.FromMinutes(1), MinutesInARow),
            StringComparer.Ordinal,
            AdminEvents.DatabaseBusy);
        _correlation = correlation;
        _busyReason = busyReason;
    }

    /// <summary>
    /// Counts a failure if it is one on a busy database, and raises the condition once the run of
    /// them has gone on for <see cref="MinutesInARow"/> clock minutes. Never throws.
    /// </summary>
    /// <returns>Whether the failure was one on a busy database, and so no defect.</returns>
    public bool Record(Exception exception)
    {
        if (_busyReason(exception) is not string reason)
        {
            return false;
        }

        _tracker.Occurred(
            new AdminConditionFact(Condition),
            episode => new AdminConditionEvent(AdminEvents.DatabaseBusy, _correlation.Current, [], [AdminFieldValues.Number(episode.Occurrences), reason]),
            episode => new AdminConditionEvent(AdminEvents.DatabaseNoLongerBusy, _correlation.Current, [], [AdminFieldValues.Number(episode.Occurrences)]));

        return true;
    }
}
