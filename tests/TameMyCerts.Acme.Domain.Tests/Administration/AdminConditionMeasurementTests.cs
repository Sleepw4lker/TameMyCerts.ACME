using System.Globalization;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Time.Testing;
using TameMyCerts.Acme.Domain.Administration;
using TameMyCerts.Acme.Domain.Tests.Fakes;

namespace TameMyCerts.Acme.Domain.Tests.Administration;

/// <summary>
/// The Admin Event condition module for producers that measure their conditions: a beginning the
/// producer dates or reports itself, a measurement of every condition of a tracker at once, the
/// conditions a tracker knows, and an update run as one under the trackers' lock (ADR 0009).
/// </summary>
public sealed class AdminConditionMeasurementTests
{
    private static readonly DateTimeOffset s_start = new(2026, 12, 5, 8, 0, 0, TimeSpan.Zero);

    private readonly FakeTimeProvider _clock = new(s_start);
    private readonly FakeAdminEventSink _sink = new();
    private readonly AdminConditionTrackers _conditions;

    public AdminConditionMeasurementTests() =>
        _conditions = new AdminConditionTrackers(new AdminEventFloodControl(_sink, _clock, NullLogger<AdminEventFloodControl>.Instance), _clock);

    // A beginning the producer dates

    [Fact]
    public void A_condition_dated_by_its_finding_begins_then_and_keeps_that_beginning_until_measured_absent()
    {
        AdminConditionTracker tracker = Busy(AdminConditionPolicy.ClearOnAbsence);

        tracker.Present(Dated("Busy", -30), Raise(), Clear());
        _clock.Advance(TimeSpan.FromDays(2));
        tracker.Present(Dated("Busy", 60), Raise(reason: "again"), Clear());
        tracker.Absent("Busy", Clear());
        tracker.Present(Dated("Busy", 3000), Raise(), Clear());

        Assert.Equal(
            [(6206, -30), (6206, -30), (6207, -30), (6206, 3000)],
            _sink.Written.Select(written => (written.Id, MinutesAfterStart(written))));
    }

    [Fact]
    public void A_condition_dated_by_its_finding_keeps_that_beginning_when_the_clock_is_set_back()
    {
        SettableClock clock = new(s_start);
        AdminConditionTrackers conditions = new(new AdminEventFloodControl(_sink, clock, NullLogger<AdminEventFloodControl>.Instance), clock);
        AdminConditionTracker tracker = conditions.Track(AdminConditionPolicy.ClearOnAbsence, StringComparer.Ordinal, AdminEvents.DatabaseBusy);

        tracker.Present(Dated("Busy", 0), Raise(), Clear());
        clock.Now = s_start.AddDays(-1);
        tracker.Present(Dated("Busy", -1440), Raise(reason: "again"), Clear());
        tracker.Absent("Busy", Clear());

        Assert.Equal(
            [(6206, 0), (6206, 0), (6207, 0)],
            _sink.Written.Select(written => (written.Id, MinutesAfterStart(written))));
    }

    // A beginning the producer reports

    [Fact]
    public void A_reported_beginning_is_carried_by_each_raise_and_the_last_one_reported_by_the_clear()
    {
        AdminConditionTracker tracker = Busy(AdminConditionPolicy.ClearOnAbsenceSince(AdminConditionCount.SinceReported));

        tracker.Present(Dated("Busy", 0), Raise(), Clear());
        tracker.Present(Dated("Busy", 5), Raise(), Clear());
        AdminConditionEpisode episode = Assert.Single(tracker.EpisodesOf("Busy"));
        tracker.Absent("Busy", Clear());

        // The second raise is not due again within the day, so only the first is written.
        Assert.Equal(5, (int)(episode.Since - s_start).TotalMinutes);
        Assert.Equal(
            [(6206, 0), (6207, 5)],
            _sink.Written.Select(written => (written.Id, MinutesAfterStart(written))));
    }

    [Fact]
    public void A_reported_beginning_once_written_is_carried_by_the_clear_only_once_a_raise_with_it_was_written()
    {
        AdminConditionTracker tracker = Busy(AdminConditionPolicy.ClearOnAbsenceSince(AdminConditionCount.SinceReportedOnceWritten));

        _sink.ThrowOnWrite = new InvalidOperationException("The channel refused the write.");
        tracker.Present(Dated("Busy", 0), Raise(), Clear());
        _sink.ThrowOnWrite = null;
        tracker.Present(Dated("Busy", 5), Raise(), Clear());
        tracker.Present(Dated("Busy", 10), Raise(), Clear());
        tracker.Absent("Busy", Clear());

        // The first raise was refused and the third was not due: the clear carries the second's.
        Assert.Equal(
            [(6206, 5), (6207, 5)],
            _sink.Written.Select(written => (written.Id, MinutesAfterStart(written))));
    }

    [Fact]
    public void A_reported_beginning_once_written_is_carried_by_the_clear_from_the_latest_raise_written()
    {
        AdminConditionTracker tracker = Busy(AdminConditionPolicy.ClearOnAbsenceSince(AdminConditionCount.SinceReportedOnceWritten));

        tracker.Present(Dated("Busy", 0), Raise(), Clear());
        _clock.Advance(TimeSpan.FromHours(25));
        tracker.Present(Dated("Busy", 5), Raise(), Clear());
        tracker.Absent("Busy", Clear());

        // The second raise is due again after a day and is written, so the clear carries its beginning, not the first's.
        Assert.Equal(
            [(6206, 0), (6206, 5), (6207, 5)],
            _sink.Written.Select(written => (written.Id, MinutesAfterStart(written))));
    }

    [Fact]
    public void A_beginning_is_reported_with_every_finding_where_the_policy_asks_for_it_and_never_where_time_ends_the_condition()
    {
        AdminConditionTracker reported = Busy(AdminConditionPolicy.ClearOnAbsenceSince(AdminConditionCount.SinceReported));
        AdminConditionTracker window = Busy(AdminConditionPolicy.SlidingWindow(TimeSpan.FromHours(1)));

        ArgumentException undated = Assert.Throws<ArgumentException>(() => reported.Present(new AdminConditionFact("Busy"), Raise(), Clear()));
        ArgumentException dated = Assert.Throws<ArgumentException>(() => window.Occurred(Dated("Busy", 0), Raise(), Clear()));
        Assert.Empty(_sink.Written);

        Assert.StartsWith("The conditions of this tracker are reported with when they began; Busy was not.", undated.Message);
        Assert.StartsWith("Only a condition its producer measures is reported with when it began; Busy was.", dated.Message);
        Assert.All([undated, dated], refused => Assert.Equal("fact", refused.ParamName));
    }

    [Fact]
    public void A_reported_beginning_is_a_count_only_a_measured_condition_has()
    {
        ArgumentOutOfRangeException sinceBeginning = Assert.Throws<ArgumentOutOfRangeException>(() => AdminConditionPolicy.ClearOnAbsenceSince(AdminConditionCount.SinceBeginning));
        Assert.Throws<ArgumentOutOfRangeException>(() => AdminConditionPolicy.ClearOnAbsenceSince(AdminConditionCount.SinceLastWritten));
        ArgumentOutOfRangeException sinceReported = Assert.Throws<ArgumentOutOfRangeException>(() => AdminConditionPolicy.ClearAfterQuietPeriod(TimeSpan.FromHours(1), AdminConditionCount.SinceReported));
        Assert.Throws<ArgumentOutOfRangeException>(() => AdminConditionPolicy.ClearAfterQuietPeriod(TimeSpan.FromHours(1), AdminConditionCount.SinceReportedOnceWritten));

        Assert.StartsWith("A measured beginning is reported since the last finding or since the last written raise.", sinceBeginning.Message);
        Assert.StartsWith("A condition that occurs counts since its beginning or since the last written event.", sinceReported.Message);
    }

    // A measurement of the whole tracker

    [Fact]
    public void A_measurement_raises_what_it_finds_and_clears_what_the_last_one_found_in_the_order_it_found_them()
    {
        AdminConditionTracker tracker = Busy(AdminConditionPolicy.ClearOnAbsence);

        tracker.Measured([Found("A", "run-1"), Found("B", "run-1"), Found("C", "run-1")]);
        tracker.Measured([Found("A", "run-2"), Found("C", "run-2")]);
        tracker.Measured([Found("A", "run-3"), Found("D", "run-3"), Found("C", "run-3")]);
        _sink.Written.Clear();
        tracker.Measured([]);

        Assert.Equal(
            [(6207, "A", "run-3"), (6207, "D", "run-3"), (6207, "C", "run-3")],
            _sink.Written.Select(written => (written.Id, written.Condition, written.Field(AdminFieldNames.CorrelationId))));
        Assert.Empty(tracker.Conditions);
    }

    [Fact]
    public void A_condition_a_measurement_no_longer_finds_is_cleared_with_its_last_finding_s_clear_before_the_next_measurement_s_raises_are_done()
    {
        AdminConditionTracker tracker = Busy(AdminConditionPolicy.ClearOnAbsence);

        tracker.Measured([Found("A", "run-1"), Found("B", "run-1")]);
        _sink.Written.Clear();
        _clock.Advance(TimeSpan.FromHours(25));
        tracker.Measured([Found("A", "run-2")]);

        Assert.Equal(
            [(6206, "A", "run-2"), (6207, "B", "run-1")],
            _sink.Written.Select(written => (written.Id, written.Condition, written.Field(AdminFieldNames.CorrelationId))));
    }

    [Fact]
    public void A_condition_found_twice_in_one_measurement_keeps_the_last_finding_in_the_place_of_the_first()
    {
        AdminConditionTracker tracker = Busy(AdminConditionPolicy.ClearOnAbsence);

        tracker.Measured([Found("A", "first"), Found("B", "run"), Found("A", "last")]);

        Assert.Equal(
            [("A", "last"), ("B", "run")],
            _sink.Written.Select(written => (written.Condition, written.Field(AdminFieldNames.CorrelationId))));
        Assert.Throws<ArgumentNullException>(() => tracker.Measured(null!));
    }

    [Fact]
    public void A_measured_condition_that_stopped_holding_is_not_cleared_again_when_no_longer_found()
    {
        AdminConditionTracker tracker = Busy(AdminConditionPolicy.ClearOnAbsence);

        tracker.Measured([Found("A", "run-1")]);
        tracker.Measured([new AdminConditionFound(new AdminConditionFact("A"), _ => null, Clear())]);
        tracker.Measured([]);

        Assert.Equal([6206, 6207], _sink.Written.Select(written => written.Id));
    }

    // What a tracker knows

    [Fact]
    public void A_tracker_lists_the_conditions_it_knows_in_the_spelling_they_were_first_reported_in()
    {
        AdminConditionTracker tracker = _conditions.Track(AdminConditionPolicy.ClearOnAbsence, StringComparer.OrdinalIgnoreCase, AdminEvents.DatabaseBusy);

        tracker.Present(new AdminConditionFact("Busy/CONTOSO"), Raise(), Clear());
        tracker.Present(new AdminConditionFact("busy/contoso"), Raise(), Clear());
        tracker.Present(new AdminConditionFact("Busy/Other"), _ => null, Clear());

        Assert.Equal(["Busy/CONTOSO", "Busy/Other"], tracker.Conditions);

        tracker.Absent("BUSY/contoso", Clear());

        Assert.Equal(["Busy/Other"], tracker.Conditions);
    }

    // An update run as one

    [Fact]
    public void An_update_run_atomically_reports_facts_and_no_tick_comes_between_its_steps()
    {
        AdminConditionTracker tracker = Busy(AdminConditionPolicy.ClearAfterQuietPeriod(TimeSpan.FromHours(1), AdminConditionCount.SinceBeginning));
        tracker.Occurred(new AdminConditionFact("Busy"), Raise(), Clear());
        _clock.Advance(TimeSpan.FromHours(2));
        bool ticked = true;
        Thread tick = new(() => ticked = _conditions.Tick());

        _conditions.Atomically(() =>
        {
            // The quiet period has passed: a tick let in now would clear the condition.
            tick.Start();
            Assert.False(tick.Join(TimeSpan.FromMilliseconds(200)));
            tracker.Occurred(new AdminConditionFact("Busy"), Raise(), Clear());
        });

        tick.Join();
        Assert.False(ticked);
        Assert.Equal([6206], _sink.Written.Select(written => written.Id));
        Assert.Throws<ArgumentNullException>(() => _conditions.Atomically(null!));
    }

    private AdminConditionTracker Busy(AdminConditionPolicy policy) => _conditions.Track(policy, StringComparer.Ordinal, AdminEvents.DatabaseBusy);

    private static AdminConditionFact Dated(string condition, int minutesAfterStart) =>
        new(condition) { Since = s_start.AddMinutes(minutesAfterStart) };

    private static AdminConditionFound Found(string condition, string correlationId) =>
        new(
            new AdminConditionFact(condition),
            _ => new AdminConditionEvent(AdminEvents.DatabaseBusy, correlationId, [], ["1", "busy"]),
            _ => new AdminConditionEvent(AdminEvents.DatabaseNoLongerBusy, correlationId, [], ["1"]));

    private static Func<AdminConditionEpisode, AdminConditionEvent?> Raise(string reason = "busy") =>
        _ => new AdminConditionEvent(AdminEvents.DatabaseBusy, "correlation", [], ["1", reason]);

    private static Func<AdminConditionEpisode, AdminConditionEvent> Clear() =>
        _ => new AdminConditionEvent(AdminEvents.DatabaseNoLongerBusy, "correlation", [], ["1"]);

    private static int MinutesAfterStart(AdminEvent written) =>
        (int)(DateTimeOffset.Parse(written.Field(AdminFieldNames.Since)!, CultureInfo.InvariantCulture) - s_start).TotalMinutes;
}
