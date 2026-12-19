namespace TameMyCerts.Acme.Domain.Administration;

/// <summary>
/// The conditions behind Admin Events, kept above <see cref="AdminEventFloodControl"/>: one
/// <see cref="AdminConditionTracker"/> per raising and clearing event pair, each owning its
/// conditions' <c>Since</c>, occurrence counts and every elapsed-time comparison, and writing through
/// the flood control (ADR 0009).
/// </summary>
/// <remarks>
/// <para>
/// The flood control keeps the rules about the whole channel: the hourly cap, the daily repeat, its
/// flush. A tracker keeps the rules about one condition: when it began, how often it occurred, and
/// when time alone ends it, by the <see cref="AdminConditionPolicy"/> its producer picks. Producers
/// report facts (an occurrence now, a condition measured present, a condition measured absent) and
/// say what each event carries; the tracker decides what is raised and cleared.
/// </para>
/// <para>
/// Every tracker runs on the wall clock this was created with, because its events carry wall-clock
/// <c>Since</c> values, and applies the clock-set-back rule of
/// <see cref="BackgroundWork.WorkSchedule.IsDue"/> to every comparison. One background work unit calls
/// <see cref="Tick"/> every cycle, immediately before the flood control's flush, so that a condition
/// time has ended is cleared before the flush would repeat it.
/// </para>
/// <para>
/// All trackers share one lock, which a producer's description of an event may re-enter, to ask
/// another tracker or report to it, without ordering locks of its own. A producer never names it:
/// one whose own state must change together with its trackers' hands the whole update to
/// <see cref="Atomically"/>.
/// </para>
/// </remarks>
public sealed class AdminConditionTrackers
{
    private readonly List<AdminConditionTracker> _trackers = [];

    /// <summary>Creates the conditions' module in front of the flood control.</summary>
    /// <param name="floodControl">Writes every event the trackers raise or clear.</param>
    /// <param name="clock">The wall clock every tracker counts by.</param>
    public AdminConditionTrackers(AdminEventFloodControl floodControl, TimeProvider clock)
    {
        ArgumentNullException.ThrowIfNull(floodControl);
        ArgumentNullException.ThrowIfNull(clock);

        FloodControl = floodControl;
        Clock = clock;
    }

    internal AdminEventFloodControl FloodControl { get; }

    internal TimeProvider Clock { get; }

    /// <summary>The lock every tracker holds while it works, re-entrant, and <see cref="Atomically"/> runs an update under.</summary>
    internal Lock Lock { get; } = new();

    /// <summary>
    /// Runs a producer's update as one, under the lock every tracker holds while it works: for a
    /// producer whose own state spans several facts or trackers, so that no tick, and no other
    /// update, comes between them. The facts the update reports re-enter the lock.
    /// </summary>
    /// <param name="update">The update, which may report facts to any tracker and ask any tracker.</param>
    public void Atomically(Action update)
    {
        ArgumentNullException.ThrowIfNull(update);

        lock (Lock)
        {
            update();
        }
    }

    /// <summary>
    /// Creates the tracker of one raising and clearing event pair. The clearing event is the one
    /// <see cref="AdminEvents.ClearingOf"/> pairs the raising events with, never one the caller names.
    /// </summary>
    /// <param name="policy">How time ends the tracker's conditions.</param>
    /// <param name="keys">
    /// How condition keys compare: ordinally, unless what a condition is about is named without regard
    /// to case. A key reported again in another spelling is the same condition, and its events keep
    /// the spelling it was first reported in.
    /// </param>
    /// <param name="raising">The events that begin or escalate the tracker's conditions, all cleared by the same event.</param>
    /// <exception cref="ArgumentException">No raising event was given, one begins no condition, or they are cleared by different events.</exception>
    public AdminConditionTracker Track(AdminConditionPolicy policy, StringComparer keys, params AdminEventDefinition[] raising)
    {
        ArgumentNullException.ThrowIfNull(policy);
        ArgumentNullException.ThrowIfNull(keys);

        if (raising.Length == 0)
        {
            throw new ArgumentException("A tracker needs at least one raising event.", nameof(raising));
        }

        HashSet<int> clearing = [];

        foreach (AdminEventDefinition definition in raising)
        {
            if (!AdminEvents.ClearingOf.TryGetValue(definition.Id, out int clearingId))
            {
                throw new ArgumentException($"Admin Event {definition.Id} {definition.Name} begins no condition with a clear.", nameof(raising));
            }

            clearing.Add(clearingId);
        }

        if (clearing.Count != 1)
        {
            throw new ArgumentException($"The raising events of one tracker are cleared by one event; these are cleared by {string.Join(", ", clearing)}.", nameof(raising));
        }

        // Stryker disable once Linq: the set holds exactly one id here, so Single and SingleOrDefault take the same
        int id = clearing.Single();
        AdminConditionTracker tracker = new(this, policy, keys, AdminEvents.All.Single(definition => definition.Id == id), [.. raising]);

        lock (Lock)
        {
            _trackers.Add(tracker);
        }

        return tracker;
    }

    /// <summary>
    /// Has every tracker apply its policy now, in the order they were created: what the background
    /// cycle calls, immediately before the flood control's flush. Never throws for a write the
    /// channel refused.
    /// </summary>
    /// <returns>Whether any tracker had anything to do.</returns>
    public bool Tick()
    {
        lock (Lock)
        {
            bool ticked = false;

            foreach (AdminConditionTracker tracker in _trackers)
            {
                ticked |= tracker.Tick();
            }

            return ticked;
        }
    }
}
