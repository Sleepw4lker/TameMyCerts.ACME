namespace TameMyCerts.Acme.Domain.Administration;

/// <summary>
/// The window <see cref="AdminConditionPolicy.SlidingWindow"/> counts over, for a producer that
/// judges several conditions from one window of its own occurrences, such as every Validation
/// attempt, and reports what it finds to their trackers (ADR 0009).
/// </summary>
/// <remarks>
/// <para>
/// It keeps the occurrences in the order they were added and drops each one the window has passed
/// as a tracker's window does: on the wall clock, with the clock-set-back rule of
/// <see cref="BackgroundWork.WorkSchedule.IsDue"/>, so that an occurrence dated after a clock set
/// back behind it is dropped at once rather than once the clock has caught up.
/// </para>
/// <para>
/// Its owner dates every occurrence and says when the window ends, from its own reading of the clock,
/// because the same reading dates what the owner reports. It is not thread-safe: its owner holds its
/// own lock around a slide and the judgement that follows it.
/// </para>
/// </remarks>
/// <typeparam name="T">An occurrence, which carries when it was counted.</typeparam>
public sealed class AdminConditionWindow<T>
{
    private readonly List<T> _entries = [];
    private readonly Func<T, DateTimeOffset> _at;
    private readonly TimeSpan _window;

    /// <summary>Creates an empty window.</summary>
    /// <param name="policy">The <see cref="AdminConditionPolicy.SlidingWindow"/> whose span the occurrences are counted over.</param>
    /// <param name="at">When an occurrence was counted.</param>
    /// <exception cref="ArgumentException"><paramref name="policy"/> is not a sliding window.</exception>
    public AdminConditionWindow(AdminConditionPolicy policy, Func<T, DateTimeOffset> at)
    {
        ArgumentNullException.ThrowIfNull(policy);
        ArgumentNullException.ThrowIfNull(at);

        if (policy.Kind != AdminConditionPolicyKind.SlidingWindow)
        {
            throw new ArgumentException("Only a sliding window has a span to count occurrences over.", nameof(policy));
        }

        _window = policy.Period;
        _at = at;
    }

    /// <summary>The occurrences in the window as of the last <see cref="Slide"/>, oldest first.</summary>
    public IReadOnlyList<T> Entries => _entries;

    /// <summary>Drops every occurrence the window has passed by <paramref name="now"/>.</summary>
    /// <param name="now">When the window ends.</param>
    public void Slide(DateTimeOffset now) =>
        _entries.RemoveAll(entry => AdminConditionTracker.Elapsed(_at(entry), now, _window));

    /// <summary>Counts an occurrence, after the ones already counted.</summary>
    /// <param name="occurrence">The occurrence.</param>
    public void Add(T occurrence) => _entries.Add(occurrence);
}
