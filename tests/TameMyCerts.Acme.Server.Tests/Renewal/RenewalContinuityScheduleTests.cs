using TameMyCerts.Acme.Domain.Renewal;
using TameMyCerts.Acme.Server.Renewal;

namespace TameMyCerts.Acme.Server.Tests.Renewal;

/// <summary>
/// When the certificates not renewed are evaluated again on this node: once a day after the last
/// evaluation, and at once when the clock has been set back behind it (ADR 0009).
/// </summary>
public sealed class RenewalContinuityScheduleTests
{
    private static readonly DateTimeOffset s_evaluatedAt = new(2026, 12, 5, 8, 0, 0, TimeSpan.Zero);

    [Fact]
    public void A_clock_set_back_behind_the_last_evaluation_makes_the_next_one_due_at_once()
    {
        RenewalContinuitySchedule schedule = new();
        schedule.Evaluated(s_evaluatedAt);

        Assert.False(schedule.IsDue(s_evaluatedAt + RenewalContinuity.EvaluationInterval - TimeSpan.FromTicks(1)));

        // The clock is set back a day, by a snapshot restore or by hand: the evaluation is due at
        // once rather than once the clock has caught up with the last one.
        Assert.True(schedule.IsDue(s_evaluatedAt.AddDays(-1)));
    }
}
