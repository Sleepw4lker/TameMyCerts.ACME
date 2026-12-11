using TameMyCerts.Acme.Domain.Administration;

namespace TameMyCerts.Acme.Domain.Tests.Administration;

/// <summary>
/// The window the sliding-window policy counts over, kept by a producer that judges several
/// conditions from one window of its own occurrences: what it keeps, and what it drops when (ADR 0009).
/// </summary>
public sealed class AdminConditionWindowTests
{
    private static readonly DateTimeOffset s_start = new(2026, 12, 5, 8, 0, 0, TimeSpan.Zero);

    private readonly AdminConditionWindow<DateTimeOffset> _window =
        new(AdminConditionPolicy.SlidingWindow(TimeSpan.FromMinutes(15)), at => at);

    [Fact]
    public void Occurrences_are_kept_in_the_order_they_were_counted()
    {
        _window.Add(At(5));
        _window.Add(At(0));
        _window.Slide(At(5));

        Assert.Equal([At(5), At(0)], _window.Entries);
    }

    [Fact]
    public void An_occurrence_is_dropped_once_the_whole_window_has_passed_and_not_before()
    {
        _window.Add(At(0));
        _window.Add(At(1));

        _window.Slide(At(14) + TimeSpan.FromSeconds(59));
        Assert.Equal([At(0), At(1)], _window.Entries);

        _window.Slide(At(15));
        Assert.Equal([At(1)], _window.Entries);
    }

    [Fact]
    public void An_occurrence_after_a_clock_set_back_behind_it_is_dropped_at_once()
    {
        _window.Add(At(0));
        _window.Add(At(-10));

        _window.Slide(At(-5));

        Assert.Equal([At(-10)], _window.Entries);
    }

    [Fact]
    public void Nothing_is_dropped_until_the_window_slides()
    {
        _window.Add(At(0));

        Assert.Equal([At(0)], _window.Entries);
    }

    [Fact]
    public void Only_a_sliding_window_has_a_span_to_count_over()
    {
        ArgumentException thrown = Assert.Throws<ArgumentException>(
            () => new AdminConditionWindow<DateTimeOffset>(AdminConditionPolicy.ClearOnAbsence, at => at));

        Assert.Equal("policy", thrown.ParamName);
        Assert.StartsWith("Only a sliding window has a span to count occurrences over.", thrown.Message);
    }

    [Fact]
    public void A_window_needs_its_policy_and_the_time_of_an_occurrence()
    {
        Assert.Throws<ArgumentNullException>(() => new AdminConditionWindow<DateTimeOffset>(null!, at => at));
        Assert.Throws<ArgumentNullException>(() => new AdminConditionWindow<DateTimeOffset>(AdminConditionPolicy.SlidingWindow(TimeSpan.FromMinutes(1)), null!));
    }

    private static DateTimeOffset At(int minutesAfterStart) => s_start.AddMinutes(minutesAfterStart);
}
