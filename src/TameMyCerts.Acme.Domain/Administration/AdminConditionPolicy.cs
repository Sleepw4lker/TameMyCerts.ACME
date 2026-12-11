namespace TameMyCerts.Acme.Domain.Administration;

/// <summary>
/// How an <see cref="AdminConditionTracker"/> ends its conditions by time: the rule a producer picks
/// when it creates its tracker, so that no producer compares elapsed time by hand (ADR 0009).
/// </summary>
/// <remarks>
/// Every policy also clears a condition its producer reports absent. The time each one compares is
/// the wall clock, with the clock-set-back rule of <see cref="BackgroundWork.WorkSchedule.IsDue"/>:
/// a clock set back behind the time compared makes the period due at once, rather than once the clock
/// has caught up with a time it has left behind.
/// </remarks>
public sealed class AdminConditionPolicy
{
    private AdminConditionPolicy(AdminConditionPolicyKind kind, TimeSpan period, TimeSpan interval, int periodsInARow, AdminConditionCount count)
    {
        Kind = kind;
        Period = period;
        Interval = interval;
        PeriodsInARow = periodsInARow;
        Count = count;
    }

    /// <summary>
    /// A condition its producer measures: present while measured present, cleared when measured
    /// absent, and nothing by time.
    /// </summary>
    public static AdminConditionPolicy ClearOnAbsence { get; } =
        new(AdminConditionPolicyKind.ClearOnAbsence, TimeSpan.Zero, TimeSpan.Zero, 0, AdminConditionCount.SinceBeginning);

    /// <summary>
    /// A condition its producer measures, as <see cref="ClearOnAbsence"/>, whose producer also measures
    /// when it began and reports that with every finding (<see cref="AdminConditionFact.Since"/>).
    /// </summary>
    /// <param name="since">
    /// Whose <c>Since</c> the clear carries: <see cref="AdminConditionCount.SinceReported"/>, the last
    /// finding's; <see cref="AdminConditionCount.SinceReportedOnceWritten"/>, the last written raise's.
    /// </param>
    /// <exception cref="ArgumentOutOfRangeException"><paramref name="since"/> is neither of the two.</exception>
    public static AdminConditionPolicy ClearOnAbsenceSince(AdminConditionCount since)
    {
        if (!IsReported(since))
        {
            throw new ArgumentOutOfRangeException(nameof(since), since, "A measured beginning is reported since the last finding or since the last written raise.");
        }

        return new(AdminConditionPolicyKind.ClearOnAbsence, TimeSpan.Zero, TimeSpan.Zero, 0, since);
    }

    internal AdminConditionPolicyKind Kind { get; }

    internal TimeSpan Period { get; }

    internal TimeSpan Interval { get; }

    internal int PeriodsInARow { get; }

    internal AdminConditionCount Count { get; }

    /// <summary>
    /// A condition that occurs, and that no measurement can show is gone: <see cref="AdminConditionTracker.Tick"/>
    /// clears it once <paramref name="quietPeriod"/> has passed since its last occurrence.
    /// </summary>
    /// <param name="quietPeriod">How long without another occurrence ends the condition.</param>
    /// <param name="count">
    /// What its events count. <see cref="AdminConditionCount.SinceBeginning"/>: every occurrence since
    /// the condition began, and every tick raises a condition not yet quiet again, so that one the cap
    /// held back is written in a later hour. <see cref="AdminConditionCount.SinceLastWritten"/>: the
    /// occurrences no written event counted, from the first of them, so that no occurrence is counted
    /// twice when the flood control repeats the condition; only an occurrence raises it.
    /// </param>
    /// <exception cref="ArgumentOutOfRangeException"><paramref name="count"/> is one a measured condition reports its beginning by.</exception>
    public static AdminConditionPolicy ClearAfterQuietPeriod(TimeSpan quietPeriod, AdminConditionCount count)
    {
        if (IsReported(count))
        {
            throw new ArgumentOutOfRangeException(nameof(count), count, "A condition that occurs counts since its beginning or since the last written event.");
        }

        return new(AdminConditionPolicyKind.ClearAfterQuietPeriod, Positive(quietPeriod), TimeSpan.Zero, 0, count);
    }

    /// <summary>
    /// A condition counted from occurrences that may simply stop coming: <see cref="AdminConditionTracker.Tick"/>,
    /// at most once every <paramref name="checkedEvery"/>, forgets every count whose last occurrence is
    /// <paramref name="period"/> old, and clears its condition if it was raised.
    /// </summary>
    /// <param name="period">How long without another occurrence a count is kept.</param>
    /// <param name="checkedEvery">How often the counts to forget are looked for.</param>
    public static AdminConditionPolicy ForgetAfter(TimeSpan period, TimeSpan checkedEvery) =>
        new(AdminConditionPolicyKind.ForgetAfter, Positive(period), Positive(checkedEvery), 0, AdminConditionCount.SinceBeginning);

    /// <summary>
    /// A condition judged on the occurrences of the last <paramref name="window"/>: each occurrence
    /// and each tick drops the occurrences the window has passed and has the producer judge the rest
    /// (<see cref="AdminConditionEpisode.Occurrences"/>, <see cref="AdminConditionEpisode.Distinct"/>),
    /// raising the condition while they meet its threshold and clearing it once they do not. A
    /// condition that begins again begins with the first occurrence after the clear that ended the
    /// last one, though the occurrences before it still count towards the threshold.
    /// </summary>
    /// <param name="window">The span occurrences are counted over.</param>
    public static AdminConditionPolicy SlidingWindow(TimeSpan window) =>
        new(AdminConditionPolicyKind.SlidingWindow, Positive(window), TimeSpan.Zero, 0, AdminConditionCount.SinceBeginning);

    /// <summary>
    /// A condition that is a run of occurrences by clock period, such as clock minutes: occurrences in
    /// each of <paramref name="periodsInARow"/> clock periods in a row raise it, and a whole clock
    /// period without one ends the run, at the next occurrence or tick, clearing the condition if it
    /// was raised.
    /// </summary>
    /// <param name="period">The clock period, counted from midnight UTC.</param>
    /// <param name="periodsInARow">How many clock periods in a row must each hold an occurrence.</param>
    public static AdminConditionPolicy RunOfClockPeriods(TimeSpan period, int periodsInARow)
    {
        ArgumentOutOfRangeException.ThrowIfLessThan(periodsInARow, 1);

        return new(AdminConditionPolicyKind.RunOfClockPeriods, Positive(period), TimeSpan.Zero, periodsInARow, AdminConditionCount.SinceBeginning);
    }

    /// <summary>Whether the producer reports the beginning with every finding.</summary>
    internal bool ReportsSince => IsReported(Count);

    private static bool IsReported(AdminConditionCount count) =>
        count is AdminConditionCount.SinceReported or AdminConditionCount.SinceReportedOnceWritten;

    private static TimeSpan Positive(TimeSpan span)
    {
        ArgumentOutOfRangeException.ThrowIfLessThanOrEqual(span, TimeSpan.Zero);

        return span;
    }
}
