namespace TameMyCerts.Acme.Domain.BackgroundWork;

/// <summary>
/// The rule by which a unit that keeps a schedule of its own decides whether its work is due.
/// </summary>
public static class WorkSchedule
{
    /// <summary>
    /// Whether work last done at <paramref name="last"/> is due again at <paramref name="now"/>:
    /// when it was never done, once <paramref name="interval"/> has passed, and at once when the
    /// clock has been set back behind <paramref name="last"/>, by a snapshot restore or by hand,
    /// rather than once the clock has caught up with a time it has left behind.
    /// </summary>
    /// <param name="last">When the work was last done, or <see langword="null"/> if never.</param>
    /// <param name="now">The current time.</param>
    /// <param name="interval">How long the work waits between runs.</param>
    /// <returns>Whether the work is due.</returns>
    public static bool IsDue(DateTimeOffset? last, DateTimeOffset now, TimeSpan interval) =>
        last is not DateTimeOffset since || now < since || now - since >= interval;
}
