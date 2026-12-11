using TameMyCerts.Acme.Domain.BackgroundWork;

namespace TameMyCerts.Acme.Domain.Tests.BackgroundWork;

/// <summary>
/// Work that keeps a schedule of its own is due when it was never done, once its interval has
/// passed, and at once after the clock was set back behind its last run.
/// </summary>
public sealed class WorkScheduleTests
{
    private static readonly DateTimeOffset s_last = new(2026, 12, 6, 12, 0, 0, TimeSpan.Zero);
    private static readonly TimeSpan s_interval = TimeSpan.FromHours(1);

    [Fact]
    public void Work_never_done_is_due()
    {
        Assert.True(WorkSchedule.IsDue(null, s_last, s_interval));
    }

    [Fact]
    public void Work_is_due_once_the_interval_has_passed_and_not_before()
    {
        Assert.False(WorkSchedule.IsDue(s_last, s_last, s_interval));
        Assert.False(WorkSchedule.IsDue(s_last, s_last + s_interval - TimeSpan.FromTicks(1), s_interval));
        Assert.True(WorkSchedule.IsDue(s_last, s_last + s_interval, s_interval));
    }

    [Fact]
    public void A_clock_set_back_behind_the_last_run_makes_the_work_due_at_once()
    {
        Assert.True(WorkSchedule.IsDue(s_last, s_last - TimeSpan.FromTicks(1), s_interval));
        Assert.True(WorkSchedule.IsDue(s_last, s_last - TimeSpan.FromDays(3), s_interval));
    }
}
