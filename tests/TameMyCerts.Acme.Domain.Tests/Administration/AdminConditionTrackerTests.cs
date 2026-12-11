using System.Globalization;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Time.Testing;
using TameMyCerts.Acme.Domain.Administration;
using TameMyCerts.Acme.Domain.Tests.Fakes;

namespace TameMyCerts.Acme.Domain.Tests.Administration;

/// <summary>
/// The Admin Event condition module: one tracker per raising and clearing event pair keeps each
/// condition's Since, its counts and the time that ends it, and writes through the flood control
/// (ADR 0009).
/// </summary>
public sealed class AdminConditionTrackerTests
{
    private static readonly DateTimeOffset s_start = new(2026, 12, 5, 8, 0, 0, TimeSpan.Zero);

    private readonly FakeTimeProvider _clock = new(s_start);
    private readonly FakeAdminEventSink _sink = new();
    private readonly AdminEventFloodControl _floodControl;
    private readonly AdminConditionTrackers _conditions;

    public AdminConditionTrackerTests()
    {
        _floodControl = new AdminEventFloodControl(_sink, _clock, NullLogger<AdminEventFloodControl>.Instance);
        _conditions = new AdminConditionTrackers(_floodControl, _clock);
    }

    // Pairing

    [Fact]
    public void A_tracker_takes_its_clearing_event_from_the_pairing_of_its_raising_events()
    {
        AdminConditionTracker tracker = _conditions.Track(
            AdminConditionPolicy.ClearOnAbsence,
            StringComparer.Ordinal,
            AdminEvents.DatabaseNearSizeLimit,
            AdminEvents.DatabaseAtSizeLimit);

        Assert.Equal(AdminEvents.DatabaseBelowSizeThreshold, tracker.Clearing);
        Assert.Equal([AdminEvents.DatabaseNearSizeLimit, AdminEvents.DatabaseAtSizeLimit], tracker.Raising);
    }

    [Fact]
    public void A_tracker_needs_raising_events_that_begin_conditions_cleared_by_one_event()
    {
        ArgumentException none = Assert.Throws<ArgumentException>(() => _conditions.Track(AdminConditionPolicy.ClearOnAbsence, StringComparer.Ordinal));
        ArgumentException noClear = Assert.Throws<ArgumentException>(() => _conditions.Track(AdminConditionPolicy.ClearOnAbsence, StringComparer.Ordinal, AdminEvents.AdminEventsSuppressed));
        ArgumentException twoClears = Assert.Throws<ArgumentException>(() => _conditions.Track(AdminConditionPolicy.ClearOnAbsence, StringComparer.Ordinal, AdminEvents.DatabaseBusy, AdminEvents.DatabaseNearSizeLimit));

        // Each refusal says which of the three it is.
        Assert.StartsWith("A tracker needs at least one raising event.", none.Message);
        Assert.StartsWith($"Admin Event {AdminEvents.AdminEventsSuppressed.Id} {AdminEvents.AdminEventsSuppressed.Name} begins no condition with a clear.", noClear.Message);
        Assert.StartsWith(
            $"The raising events of one tracker are cleared by one event; these are cleared by {AdminEvents.DatabaseNoLongerBusy.Id}, {AdminEvents.DatabaseBelowSizeThreshold.Id}.",
            twoClears.Message);
        Assert.All([none, noClear, twoClears], refused => Assert.Equal("raising", refused.ParamName));
        Assert.Throws<ArgumentNullException>(() => _conditions.Track(null!, StringComparer.Ordinal, AdminEvents.DatabaseBusy));
        Assert.Throws<ArgumentNullException>(() => _conditions.Track(AdminConditionPolicy.ClearOnAbsence, null!, AdminEvents.DatabaseBusy));
        Assert.Throws<ArgumentNullException>(() => new AdminConditionTrackers(null!, _clock));
        Assert.Throws<ArgumentNullException>(() => new AdminConditionTrackers(_floodControl, null!));
    }

    [Fact]
    public void An_event_described_outside_the_pair_is_refused()
    {
        AdminConditionTracker tracker = Busy(AdminConditionPolicy.ClearOnAbsence);

        ArgumentException raisedOutside = Assert.Throws<ArgumentException>(() => tracker.Present(new AdminConditionFact("Busy"), Describe(AdminEvents.DatabaseNoLongerBusy), Clear()));

        tracker.Present(new AdminConditionFact("Busy"), Raise(), Clear());

        ArgumentException clearedOutside = Assert.Throws<ArgumentException>(() => tracker.Absent("Busy", Describe(AdminEvents.DatabaseBusy)!));

        Assert.Equal("Admin Event 6207 DatabaseNoLongerBusy does not raise the conditions of this tracker.", raisedOutside.Message);
        Assert.StartsWith("Admin Event 6206 DatabaseBusy does not clear the conditions of this tracker; 6207 DatabaseNoLongerBusy does.", clearedOutside.Message);
        Assert.Equal("clearing", clearedOutside.ParamName);
    }

    [Fact]
    public void Every_fact_needs_its_condition_and_descriptions()
    {
        AdminConditionTracker tracker = Busy(AdminConditionPolicy.ClearOnAbsence);

        Assert.Throws<ArgumentNullException>(() => tracker.Occurred(null!, Raise(), Clear()));
        Assert.Throws<ArgumentNullException>(() => tracker.Occurred(new AdminConditionFact("Busy"), null!, Clear()));
        Assert.Throws<ArgumentNullException>(() => tracker.Present(new AdminConditionFact("Busy"), Raise(), null!));
        Assert.Throws<ArgumentNullException>(() => tracker.Absent("Busy", null!));
        Assert.Throws<ArgumentNullException>(() => tracker.AbsentScope("Busy", null!));
    }

    [Fact]
    public void A_policy_needs_a_positive_period_and_a_run_at_least_one_period()
    {
        Assert.Throws<ArgumentOutOfRangeException>(() => AdminConditionPolicy.ClearAfterQuietPeriod(TimeSpan.Zero, AdminConditionCount.SinceBeginning));
        Assert.Throws<ArgumentOutOfRangeException>(() => AdminConditionPolicy.ForgetAfter(TimeSpan.FromDays(1), TimeSpan.FromSeconds(-1)));
        Assert.Throws<ArgumentOutOfRangeException>(() => AdminConditionPolicy.SlidingWindow(TimeSpan.Zero));
        Assert.Throws<ArgumentOutOfRangeException>(() => AdminConditionPolicy.RunOfClockPeriods(TimeSpan.FromMinutes(1), 0));
    }

    // Clear on absence

    [Fact]
    public void A_condition_measured_present_carries_its_first_finding_as_Since_until_measured_absent()
    {
        AdminConditionTracker tracker = _conditions.Track(
            AdminConditionPolicy.ClearOnAbsence,
            StringComparer.Ordinal,
            AdminEvents.DatabaseNearSizeLimit,
            AdminEvents.DatabaseAtSizeLimit);

        tracker.Present(new AdminConditionFact("Capacity"), Describe(AdminEvents.DatabaseNearSizeLimit), Describe(AdminEvents.DatabaseBelowSizeThreshold)!);
        _clock.Advance(TimeSpan.FromHours(1));
        tracker.Present(new AdminConditionFact("Capacity"), Describe(AdminEvents.DatabaseAtSizeLimit), Describe(AdminEvents.DatabaseBelowSizeThreshold)!);
        _clock.Advance(TimeSpan.FromDays(3));

        Assert.False(tracker.Tick());
        Assert.False(_conditions.Tick());

        tracker.Absent("Capacity", Describe(AdminEvents.DatabaseBelowSizeThreshold)!);
        tracker.Absent("Capacity", Describe(AdminEvents.DatabaseBelowSizeThreshold)!);
        _clock.Advance(TimeSpan.FromHours(1));
        tracker.Present(new AdminConditionFact("Capacity"), Describe(AdminEvents.DatabaseNearSizeLimit), Describe(AdminEvents.DatabaseBelowSizeThreshold)!);

        Assert.Equal(
            [(6203, 0), (6204, 0), (6205, 0), (6203, 74)],
            _sink.Written.Select(written => (written.Id, HoursAfterStart(written))));
        Assert.All(_sink.Written, written => Assert.Equal("Capacity", written.Condition));
    }

    [Fact]
    public void Nothing_is_written_for_a_condition_never_raised()
    {
        AdminConditionTracker tracker = Busy(AdminConditionPolicy.ClearOnAbsence);

        tracker.Absent("Busy", Clear());
        tracker.AbsentScope("Busy", Clear());
        AdminConditionEpisode episode = tracker.Present(new AdminConditionFact("Busy"), _ => null, Clear());
        tracker.Absent("Busy", Clear());

        Assert.False(episode.Raised);
        Assert.Empty(_sink.Written);
        Assert.Empty(tracker.EpisodesOf("Busy"));
    }

    [Fact]
    public void A_key_reported_in_another_spelling_is_the_same_condition_and_keeps_its_first_spelling()
    {
        AdminConditionTracker tracker = _conditions.Track(AdminConditionPolicy.ClearOnAbsence, StringComparer.OrdinalIgnoreCase, AdminEvents.DatabaseBusy);

        tracker.Present(new AdminConditionFact("Busy/CONTOSO-CA"), Raise(), Clear());
        tracker.Present(new AdminConditionFact("busy/contoso-ca"), Raise(reason: "again"), Clear());
        tracker.Absent("BUSY/Contoso-CA", Clear());

        Assert.Equal([6206, 6207], _sink.Written.Select(written => written.Id));
        Assert.All(_sink.Written, written => Assert.Equal("Busy/CONTOSO-CA", written.Condition));
    }

    [Fact]
    public void The_envelope_carries_the_description_s_correlation_and_at_most_three_samples()
    {
        AdminConditionTracker tracker = Busy(AdminConditionPolicy.ClearOnAbsence);

        tracker.Present(
            new AdminConditionFact("Busy"),
            _ => new AdminConditionEvent(AdminEvents.DatabaseBusy, "request-1", ["a", "b", "c", "d"], ["1", "busy"]),
            Clear());

        AdminEvent raised = Assert.Single(_sink.Written);
        Assert.Equal("request-1", raised.Field(AdminFieldNames.CorrelationId));
        Assert.Equal("a b c", raised.Field(AdminFieldNames.SampleIds));
    }

    [Fact]
    public void A_finding_keeps_no_sample_and_an_occurrence_does()
    {
        AdminConditionTracker tracker = Busy(AdminConditionPolicy.ClearOnAbsence);

        AdminConditionEpisode found = tracker.Present(new AdminConditionFact("Found") { SampleId = "f1" }, RaiseWithSamples(), Clear());
        AdminConditionEpisode occurred = tracker.Occurred(new AdminConditionFact("Occurred") { SampleId = "o1" }, RaiseWithSamples(), Clear());

        Assert.Empty(found.SampleIds);
        Assert.Equal(["o1"], occurred.SampleIds);
        Assert.Equal([string.Empty, "o1"], _sink.Written.Select(written => written.Field(AdminFieldNames.SampleIds)));
    }

    [Fact]
    public void A_condition_that_stops_holding_is_cleared_and_forgotten()
    {
        AdminConditionTracker tracker = Busy(AdminConditionPolicy.ClearOnAbsence);
        tracker.Present(new AdminConditionFact("Busy"), Raise(), Clear());
        _clock.Advance(TimeSpan.FromMinutes(5));

        AdminConditionEpisode episode = tracker.Present(new AdminConditionFact("Busy"), _ => null, Clear());
        tracker.Present(new AdminConditionFact("Busy"), Raise(), Clear());

        Assert.False(episode.Raised);
        Assert.Equal([(6206, 0), (6207, 0), (6206, 0)], _sink.Written.Select(written => (written.Id, MinutesAfterStart(written) / 60)));
        Assert.Equal(5, MinutesAfterStart(_sink.Written[2]));
    }

    // Scopes

    [Fact]
    public void A_scope_lists_its_conditions_in_order_and_ends_them_together()
    {
        AdminConditionTracker tracker = Busy(AdminConditionPolicy.ClearOnAbsence);

        tracker.Occurred(new AdminConditionFact("Busy/1") { Scope = "account" }, Raise(), Clear());
        tracker.Occurred(new AdminConditionFact("Busy/2") { Scope = "account" }, _ => null, Clear());
        tracker.Occurred(new AdminConditionFact("Busy/3") { Scope = "other" }, Raise(), Clear());

        Assert.Equal(
            [("Busy/1", true), ("Busy/2", false)],
            tracker.EpisodesOf("account").Select(episode => (episode.Condition, episode.Raised)));

        tracker.AbsentScope("account", Clear());

        Assert.Empty(tracker.EpisodesOf("account"));
        Assert.Equal(
            [(6206, "Busy/1"), (6206, "Busy/3"), (6207, "Busy/1")],
            _sink.Written.Select(written => (written.Id, written.Condition)));
        Assert.Equal("Busy/3", Assert.Single(tracker.EpisodesOf("other")).Condition);
    }

    // Clear after a quiet period

    [Fact]
    public void A_condition_hands_its_producer_the_first_three_samples_it_was_counted_from()
    {
        AdminConditionTracker tracker = Busy(AdminConditionPolicy.ClearAfterQuietPeriod(TimeSpan.FromHours(24), AdminConditionCount.SinceBeginning));
        AdminConditionEpisode? episode = null;

        foreach (string sample in new[] { "o1", "o2", "o3", "o4", "o5" })
        {
            episode = tracker.Occurred(new AdminConditionFact("Busy") { SampleId = sample }, RaiseWithSamples(), Clear());
        }

        Assert.Equal(["o1", "o2", "o3"], episode!.SampleIds);
    }

    [Fact]
    public void A_quiet_condition_counted_since_its_beginning_is_cleared_with_its_beginning_and_count()
    {
        AdminConditionTracker tracker = Busy(AdminConditionPolicy.ClearAfterQuietPeriod(TimeSpan.FromHours(24), AdminConditionCount.SinceBeginning));

        foreach (string sample in new[] { "o1", "o2", "o3", "o4" })
        {
            tracker.Occurred(new AdminConditionFact("Busy") { SampleId = sample }, RaiseWithSamples(), Clear());
            _clock.Advance(TimeSpan.FromHours(1));
        }

        tracker.Occurred(new AdminConditionFact("Busy"), RaiseWithSamples(), Clear());

        _clock.SetUtcNow(s_start.AddHours(28) - TimeSpan.FromTicks(1));
        Assert.False(tracker.Tick());

        _clock.SetUtcNow(s_start.AddHours(28));
        Assert.True(tracker.Tick());

        AdminEvent first = _sink.Written[0];
        Assert.Equal("o1", first.Field(AdminFieldNames.SampleIds));
        AdminEvent cleared = _sink.Written[^1];
        Assert.Equal(6207, cleared.Id);
        Assert.Equal("5", cleared.Field(AdminFieldNames.Occurrences));
        Assert.Equal(0, HoursAfterStart(cleared));
    }

    [Fact]
    public void A_tick_raises_a_condition_counted_since_its_beginning_again_so_that_one_held_back_is_written_later()
    {
        AdminConditionTracker tracker = Busy(AdminConditionPolicy.ClearAfterQuietPeriod(TimeSpan.FromHours(24), AdminConditionCount.SinceBeginning));
        _sink.ThrowOnWrite = new InvalidOperationException("the channel is gone");
        tracker.Occurred(new AdminConditionFact("Busy"), Raise(), Clear());
        _sink.ThrowOnWrite = null;

        Assert.False(tracker.Tick());

        Assert.Equal(6206, Assert.Single(_sink.Written).Id);
    }

    [Fact]
    public void A_condition_counted_since_its_last_written_event_counts_no_occurrence_twice()
    {
        AdminConditionTracker tracker = Busy(AdminConditionPolicy.ClearAfterQuietPeriod(TimeSpan.FromHours(24), AdminConditionCount.SinceLastWritten));

        // Written at 0 h; at 1 h not due; repeated by the flush at 24 h; at 30 h not due; cleared at 54 h.
        tracker.Occurred(new AdminConditionFact("Busy"), Raise(), Clear());
        _clock.SetUtcNow(s_start.AddHours(1));
        tracker.Occurred(new AdminConditionFact("Busy"), Raise(), Clear());
        _clock.SetUtcNow(s_start.AddHours(24));
        Assert.False(tracker.Tick());
        _floodControl.FlushSuppressed();
        _clock.SetUtcNow(s_start.AddHours(30));
        AdminConditionEpisode episode = tracker.Occurred(new AdminConditionFact("Busy"), Raise(), Clear());
        _clock.SetUtcNow(s_start.AddHours(54));
        Assert.True(tracker.Tick());

        Assert.Equal(1, episode.Occurrences);
        Assert.Equal(s_start.AddHours(30), episode.Since);
        Assert.Equal(
            [(6206, "1", 0), (6206, "1", 1), (6207, "1", 1)],
            _sink.Written.Select(written => (written.Id, written.Field(AdminFieldNames.Occurrences), HoursAfterStart(written))));
    }

    [Fact]
    public void A_condition_counted_since_its_last_written_event_reports_its_written_Since_once_settled()
    {
        AdminConditionTracker tracker = Busy(AdminConditionPolicy.ClearAfterQuietPeriod(TimeSpan.FromHours(24), AdminConditionCount.SinceLastWritten));

        AdminConditionEpisode episode = tracker.Occurred(new AdminConditionFact("Busy"), Raise(), Clear());

        Assert.Equal(0, episode.Occurrences);
        Assert.Equal(s_start, episode.Since);
        Assert.Equal(s_start, Assert.Single(tracker.EpisodesOf("Busy")).Since);
    }

    [Fact]
    public void A_condition_counted_since_its_last_written_event_and_repeated_by_the_flush_is_cleared_with_what_the_repeat_carried()
    {
        AdminConditionTracker tracker = Busy(AdminConditionPolicy.ClearAfterQuietPeriod(TimeSpan.FromHours(24), AdminConditionCount.SinceLastWritten));

        // Written at 0 h; at 1 h not due; repeated by the flush at 24 h with the occurrence of 1 h;
        // quiet from 25 h, with no occurrence after the repeat to settle the count first.
        tracker.Occurred(new AdminConditionFact("Busy"), Raise(), Clear());
        _clock.SetUtcNow(s_start.AddHours(1));
        tracker.Occurred(new AdminConditionFact("Busy"), Raise(), Clear());
        _clock.SetUtcNow(s_start.AddHours(24));
        _floodControl.FlushSuppressed();
        _clock.SetUtcNow(s_start.AddHours(25));
        Assert.True(tracker.Tick());

        Assert.Equal(
            [(6206, "1", 0), (6206, "1", 1), (6207, "0", 1)],
            _sink.Written.Select(written => (written.Id, written.Field(AdminFieldNames.Occurrences), HoursAfterStart(written))));
    }

    // Forget after a period

    [Fact]
    public void Counts_are_forgotten_a_period_after_their_last_occurrence_looked_for_once_an_interval()
    {
        AdminConditionTracker tracker = Busy(AdminConditionPolicy.ForgetAfter(TimeSpan.FromDays(30), TimeSpan.FromHours(1)));
        List<string> settled = [];
        tracker.ScopeForgotten += settled.Add;

        Assert.True(tracker.Tick());
        Assert.False(tracker.Tick());

        tracker.Occurred(new AdminConditionFact("Busy/1") { Scope = "account" }, AtThree(), Clear());
        tracker.Occurred(new AdminConditionFact("Busy/1") { Scope = "account" }, AtThree(), Clear());
        tracker.Occurred(new AdminConditionFact("Busy/1") { Scope = "account" }, AtThree(), Clear());
        tracker.Occurred(new AdminConditionFact("Busy/2") { Scope = "account" }, AtThree(), Clear());
        _clock.Advance(TimeSpan.FromDays(10));
        tracker.Occurred(new AdminConditionFact("Busy/3") { Scope = "kept" }, AtThree(), Clear());
        _clock.Advance(TimeSpan.FromDays(20));

        Assert.True(tracker.Tick());

        Assert.Equal(["account"], settled);
        Assert.Empty(tracker.EpisodesOf("account"));
        Assert.Single(tracker.EpisodesOf("kept"));
        Assert.Equal([6206, 6207], _sink.Written.Select(written => written.Id));
        Assert.Equal(0, HoursAfterStart(_sink.Written[1]));
    }

    [Fact]
    public void Forgetting_needs_no_one_listening()
    {
        AdminConditionTracker tracker = Busy(AdminConditionPolicy.ForgetAfter(TimeSpan.FromDays(30), TimeSpan.FromHours(1)));
        tracker.Occurred(new AdminConditionFact("Busy"), Raise(), Clear());
        _clock.Advance(TimeSpan.FromDays(30));

        Assert.True(_conditions.Tick());

        Assert.Equal([6206, 6207], _sink.Written.Select(written => written.Id));
    }

    // Sliding window

    [Fact]
    public void A_window_raises_while_its_occurrences_meet_the_threshold_and_clears_once_they_do_not()
    {
        AdminConditionTracker tracker = Busy(AdminConditionPolicy.SlidingWindow(TimeSpan.FromHours(1)));

        Deny("a1", "o1");
        _clock.Advance(TimeSpan.FromMinutes(10));
        Deny("a1", "o2");
        Deny("a2", "o3");

        Assert.Empty(_sink.Written);

        _clock.Advance(TimeSpan.FromMinutes(10));
        AdminConditionEpisode episode = Deny("a3", "o4");

        Assert.Equal(4, episode.Occurrences);
        Assert.Equal(3, episode.Distinct);
        Assert.Equal(["o1", "o3", "o4"], episode.SampleIds);
        AdminEvent raised = Assert.Single(_sink.Written);
        Assert.Equal("4", raised.Field(AdminFieldNames.Occurrences));
        Assert.Equal("o1 o3 o4", raised.Field(AdminFieldNames.SampleIds));
        Assert.Equal(0, MinutesAfterStart(raised));

        // At 1 h the first denial leaves the window, and three Accounts remain.
        _clock.SetUtcNow(s_start.AddHours(1));
        Assert.False(tracker.Tick());

        // At 1 h 10 a1's and a2's leave it too: below the threshold, cleared with the beginning.
        _clock.SetUtcNow(s_start.AddMinutes(70));
        Assert.True(tracker.Tick());

        AdminEvent cleared = _sink.Written[^1];
        Assert.Equal(6207, cleared.Id);
        Assert.Equal(0, MinutesAfterStart(cleared));

        AdminConditionEpisode Deny(string account, string order) =>
            tracker.Occurred(new AdminConditionFact("Busy") { CountedBy = account, SampleId = order }, ThreeDistinct(), Clear());
    }

    [Fact]
    public void A_window_condition_begun_again_begins_after_the_clear_though_earlier_occurrences_still_count()
    {
        AdminConditionTracker tracker = Busy(AdminConditionPolicy.SlidingWindow(TimeSpan.FromHours(1)));

        // One Account at 0, a second at 10 min: the threshold of two is met, then the first leaves.
        Deny("a1");
        _clock.Advance(TimeSpan.FromMinutes(10));
        Deny("a2");
        _clock.SetUtcNow(s_start.AddMinutes(61));
        Assert.True(tracker.Tick());

        // A third Account at 65 min meets it again, with a2's denial from before the clear.
        _clock.SetUtcNow(s_start.AddMinutes(65));
        Deny("a3");

        Assert.Equal([(6206, 0), (6207, 0), (6206, 65)], _sink.Written.Select(written => (written.Id, MinutesAfterStart(written))));
        Assert.Equal("2", _sink.Written[^1].Field(AdminFieldNames.Occurrences));

        void Deny(string account) =>
            tracker.Occurred(new AdminConditionFact("Busy") { CountedBy = account }, TwoDistinct(), Clear());
    }

    [Fact]
    public void A_window_left_empty_is_forgotten_unless_its_condition_still_holds()
    {
        AdminConditionTracker held = Busy(AdminConditionPolicy.SlidingWindow(TimeSpan.FromHours(1)));
        AdminConditionTracker emptied = Busy(AdminConditionPolicy.SlidingWindow(TimeSpan.FromHours(1)));
        held.Occurred(new AdminConditionFact("Held"), Raise(), Clear());
        emptied.Occurred(new AdminConditionFact("Emptied"), _ => null, Clear());
        _clock.Advance(TimeSpan.FromHours(2));

        Assert.False(held.Tick());
        Assert.False(emptied.Tick());

        AdminConditionEpisode episode = Assert.Single(held.EpisodesOf("Held"));
        Assert.Equal(0, episode.Occurrences);
        Assert.Equal(s_start, episode.Since);
        Assert.Empty(emptied.EpisodesOf("Emptied"));
    }

    [Fact]
    public void A_tick_that_clears_two_window_conditions_at_once_says_that_a_condition_ended()
    {
        AdminConditionTracker tracker = Busy(AdminConditionPolicy.SlidingWindow(TimeSpan.FromHours(1)));
        Func<AdminConditionEpisode, AdminConditionEvent?> whileCounted = episode => episode.Occurrences > 0 ? Event(AdminEvents.DatabaseBusy, episode.Occurrences) : null;
        tracker.Occurred(new AdminConditionFact("First"), whileCounted, Clear());
        tracker.Occurred(new AdminConditionFact("Second"), whileCounted, Clear());
        _clock.Advance(TimeSpan.FromHours(1));

        Assert.True(tracker.Tick());

        Assert.Equal(
            [(6206, "First"), (6206, "Second"), (6207, "First"), (6207, "Second")],
            _sink.Written.Select(written => (written.Id, written.Condition)));
    }

    [Fact]
    public void A_window_condition_judged_without_an_occurrence_since_its_clear_is_dated_from_its_first()
    {
        AdminConditionTracker tracker = Busy(AdminConditionPolicy.SlidingWindow(TimeSpan.FromHours(1)));
        bool holds = true;
        tracker.Occurred(new AdminConditionFact("Busy"), _ => holds ? Event(AdminEvents.DatabaseBusy, 1) : null, Clear());
        _clock.Advance(TimeSpan.FromMinutes(1));
        holds = false;
        tracker.Tick();
        holds = true;
        _clock.Advance(TimeSpan.FromMinutes(1));

        tracker.Tick();

        Assert.Equal([(6206, 0), (6207, 0), (6206, 0)], _sink.Written.Select(written => (written.Id, MinutesAfterStart(written))));
    }

    // A run of clock periods

    [Fact]
    public void A_run_raises_once_each_of_its_clock_periods_in_a_row_had_an_occurrence_and_ends_after_a_whole_period_without()
    {
        AdminConditionTracker tracker = Busy(AdminConditionPolicy.RunOfClockPeriods(TimeSpan.FromMinutes(1), 3));

        // 8:00:30, 8:01:30: two clock minutes; 8:02:10, the third.
        _clock.Advance(TimeSpan.FromSeconds(30));
        tracker.Occurred(new AdminConditionFact("Busy"), Raise(), Clear());
        _clock.Advance(TimeSpan.FromMinutes(1));
        tracker.Occurred(new AdminConditionFact("Busy"), Raise(), Clear());
        Assert.Empty(_sink.Written);
        _clock.Advance(TimeSpan.FromSeconds(40));
        tracker.Occurred(new AdminConditionFact("Busy"), Raise(), Clear());

        AdminEvent raised = Assert.Single(_sink.Written);
        Assert.Equal("3", raised.Field(AdminFieldNames.Occurrences));
        Assert.Equal("2026-12-05T08:00:30Z", raised.Field(AdminFieldNames.Since));

        // 8:03 passes without one: at 8:03:59 the run goes on, at 8:04:00 it is over.
        _clock.SetUtcNow(s_start.AddSeconds(239));
        Assert.False(tracker.Tick());
        _clock.SetUtcNow(s_start.AddMinutes(4));
        Assert.True(tracker.Tick());

        Assert.Equal([6206, 6207], _sink.Written.Select(written => written.Id));
        Assert.Equal("2026-12-05T08:00:30Z", _sink.Written[1].Field(AdminFieldNames.Since));
    }

    [Fact]
    public void An_occurrence_after_a_quiet_period_ends_the_run_before_it_begins_one_of_its_own()
    {
        AdminConditionTracker tracker = Busy(AdminConditionPolicy.RunOfClockPeriods(TimeSpan.FromMinutes(1), 2));
        tracker.Occurred(new AdminConditionFact("Busy"), Raise(), Clear());
        _clock.Advance(TimeSpan.FromMinutes(1));
        tracker.Occurred(new AdminConditionFact("Busy"), Raise(), Clear());
        _clock.Advance(TimeSpan.FromMinutes(5));

        AdminConditionEpisode episode = tracker.Occurred(new AdminConditionFact("Busy"), Raise(), Clear());

        Assert.Equal(1, episode.Occurrences);
        Assert.False(episode.Raised);
        Assert.Equal([6206, 6207], _sink.Written.Select(written => written.Id));
    }

    // The clock set back

    [Fact]
    public void A_clock_set_back_makes_every_period_due_at_once()
    {
        SettableClock clock = new(s_start);
        AdminConditionTrackers conditions = new(new AdminEventFloodControl(_sink, clock, NullLogger<AdminEventFloodControl>.Instance), clock);
        AdminConditionTracker quiet = conditions.Track(
            AdminConditionPolicy.ClearAfterQuietPeriod(TimeSpan.FromHours(24), AdminConditionCount.SinceBeginning),
            StringComparer.Ordinal,
            AdminEvents.DatabaseBusy);
        AdminConditionTracker forgotten = conditions.Track(AdminConditionPolicy.ForgetAfter(TimeSpan.FromDays(30), TimeSpan.FromHours(1)), StringComparer.Ordinal, AdminEvents.DatabaseBusy);
        AdminConditionTracker window = conditions.Track(AdminConditionPolicy.SlidingWindow(TimeSpan.FromHours(1)), StringComparer.Ordinal, AdminEvents.DatabaseBusy);
        AdminConditionTracker run = conditions.Track(AdminConditionPolicy.RunOfClockPeriods(TimeSpan.FromMinutes(1), 1), StringComparer.Ordinal, AdminEvents.DatabaseBusy);
        Assert.True(forgotten.Tick());
        quiet.Occurred(new AdminConditionFact("Quiet"), Raise(), Clear());
        forgotten.Occurred(new AdminConditionFact("Forgotten"), Raise(), Clear());
        window.Occurred(new AdminConditionFact("Window"), episode => episode.Occurrences > 0 ? Event(AdminEvents.DatabaseBusy, episode.Occurrences) : null, Clear());
        run.Occurred(new AdminConditionFact("Run"), Raise(), Clear());

        clock.Now = s_start.AddMinutes(-1);

        Assert.True(conditions.Tick());
        Assert.Equal(
            ["Quiet", "Forgotten", "Window", "Run"],
            _sink.Written.Where(written => written.Id == AdminEvents.DatabaseNoLongerBusy.Id).Select(written => written.Condition));
    }

    [Fact]
    public void An_occurrence_after_a_clock_set_back_begins_a_run_of_its_own()
    {
        AdminConditionTracker tracker = Busy(AdminConditionPolicy.RunOfClockPeriods(TimeSpan.FromMinutes(1), 3));
        tracker.Occurred(new AdminConditionFact("Busy"), Raise(), Clear());
        _clock.Advance(TimeSpan.FromSeconds(50));
        tracker.Occurred(new AdminConditionFact("Busy"), Raise(), Clear());

        // Set back a day: the periods before it are no part of the run the next occurrences begin, so
        // two periods more are not yet three in a row, and a third is.
        _clock.AdjustTime(_clock.GetUtcNow().AddDays(-1));
        tracker.Occurred(new AdminConditionFact("Busy"), Raise(), Clear());
        _clock.Advance(TimeSpan.FromSeconds(50));
        tracker.Occurred(new AdminConditionFact("Busy"), Raise(), Clear());

        Assert.Empty(_sink.Written);

        _clock.Advance(TimeSpan.FromSeconds(50));
        AdminConditionEpisode episode = tracker.Occurred(new AdminConditionFact("Busy"), Raise(), Clear());

        AdminEvent raised = Assert.Single(_sink.Written);
        Assert.Equal(3, episode.Occurrences);
        Assert.Equal("3", raised.Field(AdminFieldNames.Occurrences));
        Assert.Equal("2026-12-04T08:00:50Z", raised.Field(AdminFieldNames.Since));
    }

    private AdminConditionTracker Busy(AdminConditionPolicy policy) => _conditions.Track(policy, StringComparer.Ordinal, AdminEvents.DatabaseBusy);

    private static AdminConditionEvent Event(AdminEventDefinition definition, int occurrences, string reason = "busy") =>
        new(
            definition,
            "correlation",
            [],
            [.. definition.OwnFieldNames.Select(name => name switch
            {
                AdminFieldNames.Occurrences => occurrences.ToString(CultureInfo.InvariantCulture),
                AdminFieldNames.Reason => reason,
                _ => "1",
            })]);

    private static Func<AdminConditionEpisode, AdminConditionEvent?> Describe(AdminEventDefinition definition) =>
        episode => Event(definition, episode.Occurrences);

    private static Func<AdminConditionEpisode, AdminConditionEvent?> Raise(string reason = "busy") =>
        episode => Event(AdminEvents.DatabaseBusy, episode.Occurrences, reason);

    private static Func<AdminConditionEpisode, AdminConditionEvent?> RaiseWithSamples() =>
        episode => Event(AdminEvents.DatabaseBusy, episode.Occurrences) with { SampleIds = episode.SampleIds };

    private static Func<AdminConditionEpisode, AdminConditionEvent?> AtThree() =>
        episode => episode.Occurrences >= 3 ? Event(AdminEvents.DatabaseBusy, episode.Occurrences) : null;

    private static Func<AdminConditionEpisode, AdminConditionEvent?> TwoDistinct() =>
        episode => episode.Distinct >= 2 ? Event(AdminEvents.DatabaseBusy, episode.Occurrences) : null;

    private static Func<AdminConditionEpisode, AdminConditionEvent?> ThreeDistinct() =>
        episode => episode.Distinct >= 3 ? Event(AdminEvents.DatabaseBusy, episode.Occurrences) with { SampleIds = episode.SampleIds } : null;

    private static Func<AdminConditionEpisode, AdminConditionEvent> Clear() =>
        episode => Event(AdminEvents.DatabaseNoLongerBusy, episode.Occurrences);

    private static int HoursAfterStart(AdminEvent written) => MinutesAfterStart(written) / 60;

    private static int MinutesAfterStart(AdminEvent written) =>
        (int)(DateTimeOffset.Parse(written.Field(AdminFieldNames.Since)!, CultureInfo.InvariantCulture) - s_start).TotalMinutes;
}
