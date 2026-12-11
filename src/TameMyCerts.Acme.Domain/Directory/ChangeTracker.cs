namespace TameMyCerts.Acme.Domain.Directory;

/// <summary>
/// Remembers which keys held at the last observation, and says what appeared and what cleared at
/// the next: the change-only logging Discovery's lines share, so that a condition that lasts is
/// written once when it begins and once when it ends, not on every refresh.
/// </summary>
/// <remarks>
/// <para>
/// The memory is this instance's and lives only as long as the process does, so that after a restart
/// every key that still holds appears once more: a restart re-announces what is still open. What a
/// key is decides what counts as one condition; anything that is not part of it, such as the text
/// of a reason, cannot make a new transition.
/// </para>
/// <para>
/// An observation is the whole set that holds now, never a part of it, and is made only when the
/// source was read in full: a refresh that failed observes nothing, so that an outage clears
/// nothing.
/// </para>
/// </remarks>
/// <typeparam name="TKey">What identifies one condition, compared by value.</typeparam>
public sealed class ChangeTracker<TKey>
    where TKey : notnull
{
    private readonly Lock _observing = new();
    private HashSet<TKey> _held = [];

    /// <summary>
    /// Records <paramref name="current"/> as what holds now and reports how it differs from what
    /// held at the previous observation: the keys that were not held then (in the order given) and
    /// the keys that are no longer held (in the order they were first observed).
    /// </summary>
    public ObservedChange<TKey> Observe(IEnumerable<TKey> current)
    {
        ArgumentNullException.ThrowIfNull(current);

        TKey[] given = [.. current];
        HashSet<TKey> now = [.. given];

        lock (_observing)
        {
            TKey[] appeared = [.. given.Where(key => !_held.Contains(key)).Distinct()];
            TKey[] cleared = [.. _held.Where(key => !now.Contains(key))];

            _held = now;

            return new ObservedChange<TKey>(appeared, cleared);
        }
    }
}

/// <summary>What <see cref="ChangeTracker{TKey}.Observe"/> found different from the observation before.</summary>
/// <typeparam name="TKey">What identifies one condition.</typeparam>
/// <param name="Appeared">The keys that hold now and did not before.</param>
/// <param name="Cleared">The keys that held before and do not now.</param>
public sealed record ObservedChange<TKey>(IReadOnlyList<TKey> Appeared, IReadOnlyList<TKey> Cleared)
    where TKey : notnull;
