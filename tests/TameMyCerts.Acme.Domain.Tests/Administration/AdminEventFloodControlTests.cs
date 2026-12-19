using System.Globalization;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Time.Testing;
using TameMyCerts.Acme.Domain.Administration;
using TameMyCerts.Acme.Domain.Tests.Fakes;

namespace TameMyCerts.Acme.Domain.Tests.Administration;

/// <summary>
/// The flood control turns the stream of "present" and "absent" its callers report into the Admin
/// Events an administrator reads (ADR 0009): a condition when it begins and when it clears, again
/// after a day or a restart, an escalation as news, never more than the hourly cap, and never a
/// failed write that reaches the caller.
/// </summary>
public sealed class AdminEventFloodControlTests
{
    // Stand-ins for the events later issues declare: the flood control knows nothing of them but
    // their identifier and their condition.
    private static readonly AdminEventDefinition s_begins = new(6001, "ConditionBegan", AdminEventLevel.Warning, []);
    private static readonly AdminEventDefinition s_escalates = new(6002, "ConditionEscalated", AdminEventLevel.Error, []);
    private static readonly AdminEventDefinition s_clears = new(6003, "ConditionCleared", AdminEventLevel.Information, []);
    private static readonly AdminEventDefinition s_occurs = new(6004, "SomethingOccurred", AdminEventLevel.Error, []);
    private static readonly AdminEventDefinition s_counts = new(6005, "ConditionCounted", AdminEventLevel.Warning, [AdminFieldNames.Count]);

    private readonly FakeTimeProvider _clock = new(new DateTimeOffset(2026, 12, 5, 8, 0, 0, TimeSpan.Zero));
    private readonly FakeAdminEventSink _sink = new();
    private readonly AdminEventFloodControl _floodControl;

    public AdminEventFloodControlTests() =>
        _floodControl = new AdminEventFloodControl(_sink, _clock, NullLogger<AdminEventFloodControl>.Instance);

    [Fact]
    public void A_condition_is_written_when_it_begins_and_not_again_while_nothing_changes()
    {
        Assert.Equal(AdminEventWriteOutcome.Written, _floodControl.Raise(Begins("ca/CONTOSO-CA")));

        _clock.Advance(TimeSpan.FromMinutes(30));

        Assert.Equal(AdminEventWriteOutcome.NotDue, _floodControl.Raise(Begins("ca/CONTOSO-CA")));
        Assert.Single(_sink.Written);
        Assert.True(_floodControl.IsActive("ca/CONTOSO-CA"));
    }

    [Fact]
    public void Conditions_are_kept_apart_by_their_key()
    {
        _floodControl.Raise(Begins("ca/CONTOSO-CA"));

        Assert.Equal(AdminEventWriteOutcome.Written, _floodControl.Raise(Begins("ca/FABRIKAM-CA")));
        Assert.False(_floodControl.IsActive("ca/WOODGROVE-CA"));
    }

    [Fact]
    public void A_condition_is_written_when_it_clears_and_forgotten()
    {
        _floodControl.Raise(Begins("ca/CONTOSO-CA"));

        Assert.Equal(AdminEventWriteOutcome.Written, _floodControl.Clear(Clears("ca/CONTOSO-CA")));
        Assert.False(_floodControl.IsActive("ca/CONTOSO-CA"));
        Assert.Equal([6001, 6003], _sink.Written.Select(written => written.Id));

        Assert.Equal(AdminEventWriteOutcome.NotDue, _floodControl.Clear(Clears("ca/CONTOSO-CA")));
    }

    [Fact]
    public void A_condition_that_was_never_raised_needs_no_clear()
    {
        Assert.Equal(AdminEventWriteOutcome.NotDue, _floodControl.Clear(Clears("ca/CONTOSO-CA")));
        Assert.Empty(_sink.Written);
    }

    [Fact]
    public void A_condition_still_active_after_a_day_is_written_again_and_not_a_moment_before()
    {
        _floodControl.Raise(Begins("ca/CONTOSO-CA"));

        _clock.Advance(AdminEventFloodControl.RepeatInterval - TimeSpan.FromTicks(1));
        Assert.Equal(AdminEventWriteOutcome.NotDue, _floodControl.Raise(Begins("ca/CONTOSO-CA")));

        _clock.Advance(TimeSpan.FromTicks(1));
        Assert.Equal(AdminEventWriteOutcome.Written, _floodControl.Raise(Begins("ca/CONTOSO-CA")));

        _clock.Advance(TimeSpan.FromHours(1));
        Assert.Equal(AdminEventWriteOutcome.NotDue, _floodControl.Raise(Begins("ca/CONTOSO-CA")));
        Assert.Equal(2, _sink.Written.Count);
    }

    [Fact]
    public void The_repeat_interval_is_a_day()
    {
        Assert.Equal(TimeSpan.FromHours(24), AdminEventFloodControl.RepeatInterval);
    }

    [Fact]
    public void A_condition_still_present_after_a_restart_is_written_once_more()
    {
        _floodControl.Raise(Begins("ca/CONTOSO-CA"));
        AdminEventFloodControl restarted = new(_sink, _clock, NullLogger<AdminEventFloodControl>.Instance);

        Assert.Equal(AdminEventWriteOutcome.Written, restarted.Raise(Begins("ca/CONTOSO-CA")));
        Assert.Equal(AdminEventWriteOutcome.NotDue, restarted.Raise(Begins("ca/CONTOSO-CA")));
        Assert.Equal(2, _sink.Written.Count);
    }

    [Fact]
    public void An_escalation_is_written_at_once_and_so_is_its_return()
    {
        _floodControl.Raise(Begins("ad"));

        Assert.Equal(AdminEventWriteOutcome.Written, _floodControl.Raise(Escalates("ad")));
        Assert.Equal(AdminEventWriteOutcome.NotDue, _floodControl.Raise(Escalates("ad")));
        Assert.Equal(AdminEventWriteOutcome.Written, _floodControl.Raise(Begins("ad")));
        Assert.Equal([6001, 6002, 6001], _sink.Written.Select(written => written.Id));
    }

    [Fact]
    public void An_occurrence_is_written_every_time_under_the_cap()
    {
        Assert.Equal(AdminEventWriteOutcome.Written, _floodControl.Occur(Occurs("certificate/01")));
        Assert.Equal(AdminEventWriteOutcome.Written, _floodControl.Occur(Occurs("certificate/01")));
        Assert.False(_floodControl.IsActive("certificate/01"));
    }

    [Fact]
    public void At_most_sixty_events_are_written_in_an_hour_and_the_rest_are_counted_into_one_summary()
    {
        Assert.Equal(60, AdminEventFloodControl.CapPerWindow);
        Assert.Equal(TimeSpan.FromHours(1), AdminEventFloodControl.CapWindow);

        for (int index = 0; index < 60; index++)
        {
            Assert.Equal(AdminEventWriteOutcome.Written, _floodControl.Occur(Occurs($"certificate/{index}")));
        }

        Assert.Equal(AdminEventWriteOutcome.Suppressed, _floodControl.Occur(Occurs("certificate/60")));
        Assert.Equal(AdminEventWriteOutcome.Suppressed, _floodControl.Raise(Begins("ca/CONTOSO-CA")));
        Assert.Equal(AdminEventWriteOutcome.Suppressed, _floodControl.Occur(Occurs("certificate/61")));
        Assert.Equal(60, _sink.Written.Count);

        _clock.Advance(TimeSpan.FromMinutes(59));
        Assert.False(_floodControl.FlushSuppressed());

        _clock.Advance(TimeSpan.FromMinutes(1));
        Assert.True(_floodControl.FlushSuppressed());

        AdminEvent summary = _sink.Written[^1];
        Assert.Equal(AdminEvents.AdminEventsSuppressed.Id, summary.Id);
        Assert.Equal("3", summary.Field(AdminFieldNames.SuppressedEvents));
        Assert.Equal("6001=1 6004=2", summary.Field(AdminFieldNames.SuppressedEventIds));
        Assert.Equal("2026-12-05T08:00:00Z", summary.Field(AdminFieldNames.Since));
        Assert.Equal("2026-12-05T09:00:00Z", summary.Field(AdminFieldNames.Until));
    }

    [Fact]
    public void The_summary_is_not_counted_against_the_next_window()
    {
        for (int index = 0; index < 61; index++)
        {
            _floodControl.Occur(Occurs($"certificate/{index}"));
        }

        _clock.Advance(AdminEventFloodControl.CapWindow);
        _floodControl.FlushSuppressed();

        for (int index = 0; index < 60; index++)
        {
            Assert.Equal(AdminEventWriteOutcome.Written, _floodControl.Occur(Occurs($"certificate/{index}")));
        }

        Assert.Equal(60 + 1 + 60, _sink.Written.Count);
    }

    [Fact]
    public void A_window_that_held_nothing_back_ends_without_a_summary()
    {
        _floodControl.Occur(Occurs("certificate/01"));
        _clock.Advance(AdminEventFloodControl.CapWindow);

        Assert.False(_floodControl.FlushSuppressed());
        Assert.Single(_sink.Written);
    }

    [Fact]
    public void The_first_call_after_the_window_writes_the_summary_before_its_own_event()
    {
        for (int index = 0; index < 61; index++)
        {
            _floodControl.Occur(Occurs($"certificate/{index}"));
        }

        _clock.Advance(AdminEventFloodControl.CapWindow);

        Assert.Equal(AdminEventWriteOutcome.Written, _floodControl.Raise(Begins("ca/CONTOSO-CA")));
        Assert.Equal([AdminEvents.AdminEventsSuppressed.Id, 6001], _sink.Written.TakeLast(2).Select(written => written.Id));
    }

    [Fact]
    public void A_clear_after_the_window_writes_the_summary_before_the_clear()
    {
        _floodControl.Raise(Begins("ca/CONTOSO-CA"));

        for (int index = 0; index < AdminEventFloodControl.CapPerWindow; index++)
        {
            _floodControl.Occur(Occurs($"certificate/{index}"));
        }

        _clock.Advance(AdminEventFloodControl.CapWindow);

        Assert.Equal(AdminEventWriteOutcome.Written, _floodControl.Clear(Clears("ca/CONTOSO-CA")));
        Assert.Equal([AdminEvents.AdminEventsSuppressed.Id, 6003], _sink.Written.TakeLast(2).Select(written => written.Id));
    }

    [Fact]
    public void A_condition_held_back_by_the_cap_is_counted_once_per_window_and_written_in_the_next()
    {
        FillTheWindow();

        Assert.Equal(AdminEventWriteOutcome.Suppressed, _floodControl.Raise(Begins("ca/CONTOSO-CA")));
        Assert.Equal(AdminEventWriteOutcome.Suppressed, _floodControl.Raise(Begins("ca/CONTOSO-CA")));
        Assert.True(_floodControl.IsActive("ca/CONTOSO-CA"));

        _clock.Advance(AdminEventFloodControl.CapWindow);

        Assert.Equal(AdminEventWriteOutcome.Written, _floodControl.Raise(Begins("ca/CONTOSO-CA")));
        AdminEvent summary = _sink.Written[^2];
        Assert.Equal("1", summary.Field(AdminFieldNames.SuppressedEvents));
    }

    [Fact]
    public void An_escalation_held_back_by_the_cap_is_counted_as_well()
    {
        FillTheWindow();
        _floodControl.Raise(Begins("ad"));

        Assert.Equal(AdminEventWriteOutcome.Suppressed, _floodControl.Raise(Escalates("ad")));

        _clock.Advance(AdminEventFloodControl.CapWindow);
        _floodControl.FlushSuppressed();
        Assert.Equal("6001=1 6002=1", _sink.Written[^1].Field(AdminFieldNames.SuppressedEventIds));
    }

    [Fact]
    public void The_clear_of_a_condition_whose_beginning_was_held_back_is_not_written()
    {
        FillTheWindow();
        _floodControl.Raise(Begins("ca/CONTOSO-CA"));
        _clock.Advance(AdminEventFloodControl.CapWindow);

        Assert.Equal(AdminEventWriteOutcome.NotDue, _floodControl.Clear(Clears("ca/CONTOSO-CA")));
        Assert.False(_floodControl.IsActive("ca/CONTOSO-CA"));
    }

    [Fact]
    public void A_failed_write_is_swallowed_counted_and_logged_and_never_reaches_the_caller()
    {
        RecordingLogger<AdminEventFloodControl> logger = new();
        AdminEventFloodControl floodControl = new(_sink, _clock, logger);
        _sink.ThrowOnWrite = new InvalidOperationException("the channel is not enabled");

        Assert.Equal(AdminEventWriteOutcome.Failed, floodControl.Raise(Begins("ca/CONTOSO-CA")));

        Assert.Equal(1, floodControl.FailedWrites);
        Assert.True(floodControl.IsActive("ca/CONTOSO-CA"));
        Assert.Equal(
            [(LogLevel.Error, "Failed to write Admin Event 6001 ConditionBegan for condition ca/CONTOSO-CA. The operation that raised it is unaffected; the condition is tried again when it is next raised.")],
            logger.Entries);
    }

    [Fact]
    public void A_condition_whose_write_failed_is_tried_again_at_its_next_raise()
    {
        _sink.ThrowOnWrite = new InvalidOperationException("the channel is not enabled");
        _floodControl.Raise(Begins("ca/CONTOSO-CA"));
        _sink.ThrowOnWrite = null;

        Assert.Equal(AdminEventWriteOutcome.Written, _floodControl.Raise(Begins("ca/CONTOSO-CA")));
        Assert.Equal(AdminEventWriteOutcome.NotDue, _floodControl.Raise(Begins("ca/CONTOSO-CA")));
    }

    [Fact]
    public void The_clear_of_a_condition_whose_beginning_failed_is_not_written()
    {
        _sink.ThrowOnWrite = new InvalidOperationException("the channel is not enabled");
        _floodControl.Raise(Begins("ca/CONTOSO-CA"));
        _sink.ThrowOnWrite = null;

        Assert.Equal(AdminEventWriteOutcome.NotDue, _floodControl.Clear(Clears("ca/CONTOSO-CA")));
        Assert.Empty(_sink.Written);
    }

    [Fact]
    public void The_clear_of_a_condition_whose_beginning_was_written_is_written_even_when_a_repeat_failed()
    {
        _floodControl.Raise(Begins("ca/CONTOSO-CA"));
        _clock.Advance(AdminEventFloodControl.RepeatInterval);
        _sink.ThrowOnWrite = new InvalidOperationException("the channel is not enabled");
        _floodControl.Raise(Begins("ca/CONTOSO-CA"));
        _sink.ThrowOnWrite = null;

        Assert.Equal(AdminEventWriteOutcome.Written, _floodControl.Clear(Clears("ca/CONTOSO-CA")));
    }

    [Fact]
    public void The_clear_of_a_written_condition_is_exempt_from_the_cap_like_the_summary()
    {
        _floodControl.Raise(Begins("ca/CONTOSO-CA"));
        _clock.Advance(AdminEventFloodControl.CapWindow);
        FillTheWindow();

        Assert.Equal(AdminEventWriteOutcome.Written, _floodControl.Clear(Clears("ca/CONTOSO-CA")));
        Assert.Equal(6003, _sink.Written[^1].Id);

        // Not counted against the cap either: the window held nothing back.
        _clock.Advance(AdminEventFloodControl.CapWindow);
        Assert.False(_floodControl.FlushSuppressed());
    }

    [Fact]
    public void A_clear_the_channel_refused_is_kept_and_written_at_the_next_flush()
    {
        _floodControl.Raise(Begins("ca/CONTOSO-CA"));
        _sink.ThrowOnWrite = new InvalidOperationException("the channel is not enabled");

        Assert.Equal(AdminEventWriteOutcome.Failed, _floodControl.Clear(Clears("ca/CONTOSO-CA")));
        Assert.False(_floodControl.IsActive("ca/CONTOSO-CA"));

        // Refused again: still kept.
        Assert.True(_floodControl.FlushSuppressed());
        _sink.ThrowOnWrite = null;

        Assert.True(_floodControl.FlushSuppressed());
        Assert.Equal([6001, 6003], _sink.Written.Select(written => written.Id));
        Assert.False(_floodControl.FlushSuppressed());
        Assert.Equal(2, _sink.Written.Count);
    }

    [Fact]
    public void A_clear_still_kept_is_dropped_when_the_condition_is_raised_again_first_and_its_next_clear_is_written()
    {
        _floodControl.Raise(Begins("ca/CONTOSO-CA"));
        _sink.ThrowOnWrite = new InvalidOperationException("the channel is not enabled");
        _floodControl.Clear(Clears("ca/CONTOSO-CA"));

        // Back before its clear reached the channel, and its new beginning refused as well: what
        // the collector saw begin is still open, so the next clear is owed all the same.
        Assert.Equal(AdminEventWriteOutcome.Failed, _floodControl.Raise(Begins("ca/CONTOSO-CA")));
        Assert.True(_floodControl.IsActive("ca/CONTOSO-CA"));
        _sink.ThrowOnWrite = null;

        Assert.False(_floodControl.FlushSuppressed());
        Assert.Equal([6001], _sink.Written.Select(written => written.Id));

        Assert.Equal(AdminEventWriteOutcome.Written, _floodControl.Clear(Clears("ca/CONTOSO-CA")));
        Assert.Equal([6001, 6003], _sink.Written.Select(written => written.Id));
    }

    [Fact]
    public void A_condition_still_active_is_written_again_by_the_flush_after_a_day_without_being_raised()
    {
        _floodControl.Raise(Begins("client/01"));

        _clock.Advance(AdminEventFloodControl.RepeatInterval - TimeSpan.FromTicks(1));
        Assert.False(_floodControl.FlushSuppressed());

        _clock.Advance(TimeSpan.FromTicks(1));
        Assert.True(_floodControl.FlushSuppressed());
        Assert.Equal([6001, 6001], _sink.Written.Select(written => written.Id));

        // Written now, so neither the flush nor a raise writes it again for another day.
        Assert.False(_floodControl.FlushSuppressed());
        Assert.Equal(AdminEventWriteOutcome.NotDue, _floodControl.Raise(Begins("client/01")));
        Assert.Equal(2, _sink.Written.Count);
    }

    [Fact]
    public void The_repeat_carries_the_fields_of_the_latest_raise_even_when_that_raise_was_not_due()
    {
        _floodControl.Raise(Counts("client/01", "3"));
        _clock.Advance(TimeSpan.FromHours(2));
        Assert.Equal(AdminEventWriteOutcome.NotDue, _floodControl.Raise(Counts("client/01", "5")));

        _clock.Advance(AdminEventFloodControl.RepeatInterval);
        _floodControl.FlushSuppressed();

        Assert.Equal(["3", "5"], _sink.Written.Select(written => written.Field(AdminFieldNames.Count)));
    }

    [Fact]
    public void A_repeat_held_back_by_the_cap_is_counted_once_and_written_by_a_flush_in_the_next_window()
    {
        _floodControl.Raise(Begins("client/01"));
        _clock.Advance(AdminEventFloodControl.RepeatInterval);
        FillTheWindow();

        Assert.True(_floodControl.FlushSuppressed());
        Assert.False(_floodControl.FlushSuppressed());
        Assert.Equal(AdminEventWriteOutcome.Suppressed, _floodControl.Raise(Begins("client/01")));

        _clock.Advance(AdminEventFloodControl.CapWindow);
        Assert.True(_floodControl.FlushSuppressed());

        Assert.Equal([AdminEvents.AdminEventsSuppressed.Id, 6001], _sink.Written.TakeLast(2).Select(written => written.Id));
        Assert.Equal("6001=1", _sink.Written[^2].Field(AdminFieldNames.SuppressedEventIds));
    }

    [Fact]
    public void A_repeat_the_channel_refused_is_tried_again_at_the_next_flush()
    {
        _floodControl.Raise(Begins("client/01"));
        _clock.Advance(AdminEventFloodControl.RepeatInterval);
        _sink.ThrowOnWrite = new InvalidOperationException("the channel is not enabled");
        Assert.True(_floodControl.FlushSuppressed());
        _sink.ThrowOnWrite = null;

        Assert.True(_floodControl.FlushSuppressed());
        Assert.Equal([6001, 6001], _sink.Written.Select(written => written.Id));
    }

    [Fact]
    public void A_condition_never_written_is_left_to_its_next_raise_rather_than_the_flush()
    {
        _sink.ThrowOnWrite = new InvalidOperationException("the channel is not enabled");
        _floodControl.Raise(Begins("client/01"));
        _sink.ThrowOnWrite = null;

        _clock.Advance(AdminEventFloodControl.RepeatInterval);

        Assert.False(_floodControl.FlushSuppressed());
        Assert.Empty(_sink.Written);
    }

    [Fact]
    public void A_failed_write_counts_against_the_cap_so_that_a_broken_channel_is_not_hammered()
    {
        _sink.ThrowOnWrite = new InvalidOperationException("the channel is not enabled");

        for (int index = 0; index < 60; index++)
        {
            Assert.Equal(AdminEventWriteOutcome.Failed, _floodControl.Occur(Occurs($"certificate/{index}")));
        }

        Assert.Equal(AdminEventWriteOutcome.Suppressed, _floodControl.Occur(Occurs("certificate/60")));
        Assert.Equal(60, _sink.Attempts);
        Assert.Equal(60, _floodControl.FailedWrites);
    }

    [Fact]
    public void A_summary_that_fails_is_counted_like_any_other_write_and_its_counts_are_not_carried_over()
    {
        for (int index = 0; index < 61; index++)
        {
            _floodControl.Occur(Occurs($"certificate/{index}"));
        }

        _clock.Advance(AdminEventFloodControl.CapWindow);
        _sink.ThrowOnWrite = new InvalidOperationException("the channel is not enabled");

        Assert.True(_floodControl.FlushSuppressed());
        Assert.Equal(1, _floodControl.FailedWrites);

        _sink.ThrowOnWrite = null;
        _clock.Advance(AdminEventFloodControl.CapWindow);
        Assert.False(_floodControl.FlushSuppressed());
    }

    [Fact]
    public void Tells_the_Diagnostic_Log_once_per_window_that_the_cap_was_reached()
    {
        RecordingLogger<AdminEventFloodControl> logger = new();
        AdminEventFloodControl floodControl = new(_sink, _clock, logger);

        for (int index = 0; index < 61; index++)
        {
            floodControl.Occur(Occurs($"certificate/{index}"));
        }

        // Told by the first event held back, and not again by the next.
        Assert.Single(logger.Entries);
        floodControl.Occur(Occurs("certificate/61"));

        (LogLevel level, string message) = Assert.Single(logger.Entries);
        Assert.Equal(LogLevel.Warning, level);
        Assert.StartsWith("60 Admin Events were written in the last hour, the most this ACME Server writes in one; further ones are counted until ", message);
        Assert.EndsWith(" and summarised then in one Admin Event 6500.", message);
        Assert.Contains(" until " + new DateTimeOffset(2026, 12, 5, 9, 0, 0, TimeSpan.Zero).ToString(CultureInfo.InvariantCulture) + " and ", message);
    }

    [Fact]
    public void A_flush_with_no_window_yet_starts_one()
    {
        Assert.False(_floodControl.FlushSuppressed());
        _clock.Advance(AdminEventFloodControl.CapWindow);
        Assert.False(_floodControl.FlushSuppressed());
        Assert.Empty(_sink.Written);
    }

    [Fact]
    public void A_clock_set_back_does_not_hold_the_cap_window_open_longer_than_an_hour()
    {
        // A snapshot restore or a clock set by hand: the window began "after" now, and must not
        // stay open until the clock catches up with it.
        SettableClock clock = new(_clock.GetUtcNow());
        AdminEventFloodControl floodControl = new(_sink, clock, NullLogger<AdminEventFloodControl>.Instance);

        for (int index = 0; index < AdminEventFloodControl.CapPerWindow; index++)
        {
            floodControl.Occur(Occurs($"fill/{index}"));
        }

        Assert.Equal(AdminEventWriteOutcome.Suppressed, floodControl.Occur(Occurs("certificate/60")));

        clock.Now -= TimeSpan.FromDays(1);

        Assert.Equal(AdminEventWriteOutcome.Written, floodControl.Occur(Occurs("certificate/61")));
        Assert.Equal([AdminEvents.AdminEventsSuppressed.Id, s_occurs.Id], _sink.Written.TakeLast(2).Select(written => written.Id));
        Assert.Equal("6004=1", _sink.Written[^2].Field(AdminFieldNames.SuppressedEventIds));
    }

    [Fact]
    public void A_clock_set_back_does_not_hold_off_the_repeat_beyond_a_day()
    {
        SettableClock clock = new(_clock.GetUtcNow());
        AdminEventFloodControl floodControl = new(_sink, clock, NullLogger<AdminEventFloodControl>.Instance);
        floodControl.Raise(Begins("ca/CONTOSO-CA"));

        clock.Now -= TimeSpan.FromDays(2);

        // Written at once rather than three days from now, and the repeat counts from then.
        Assert.Equal(AdminEventWriteOutcome.Written, floodControl.Raise(Begins("ca/CONTOSO-CA")));
        clock.Now += TimeSpan.FromHours(1);
        Assert.Equal(AdminEventWriteOutcome.NotDue, floodControl.Raise(Begins("ca/CONTOSO-CA")));
        Assert.Equal(2, _sink.Written.Count);
    }

    [Fact]
    public void A_clock_set_back_does_not_hold_off_the_flush_s_repeat_beyond_a_day_either()
    {
        SettableClock clock = new(_clock.GetUtcNow());
        AdminEventFloodControl floodControl = new(_sink, clock, NullLogger<AdminEventFloodControl>.Instance);
        floodControl.Raise(Begins("ca/CONTOSO-CA"));

        clock.Now -= TimeSpan.FromDays(2);

        Assert.True(floodControl.FlushSuppressed());
        Assert.Equal([s_begins.Id, s_begins.Id], _sink.Written.Select(written => written.Id));
        Assert.False(floodControl.FlushSuppressed());
    }

    [Fact]
    public void An_event_is_known_as_written_while_it_is_the_last_one_written_for_its_condition_by_its_raise_or_the_flush()
    {
        AdminEvent first = Begins("ca/CONTOSO-CA");
        _floodControl.Raise(first);

        Assert.True(_floodControl.WasWritten(first));

        _clock.Advance(TimeSpan.FromHours(1));
        AdminEvent second = Begins("ca/CONTOSO-CA");
        _floodControl.Raise(second);

        Assert.False(_floodControl.WasWritten(second));
        Assert.True(_floodControl.WasWritten(first));

        // The repeat writes the latest raise, which its owner can now tell.
        _clock.Advance(AdminEventFloodControl.RepeatInterval);
        _floodControl.FlushSuppressed();

        Assert.True(_floodControl.WasWritten(second));
        Assert.False(_floodControl.WasWritten(first));

        _floodControl.Clear(Clears("ca/CONTOSO-CA"));

        Assert.False(_floodControl.WasWritten(second));
    }

    [Fact]
    public void A_raise_held_back_or_refused_is_not_known_as_written()
    {
        _sink.ThrowOnWrite = new InvalidOperationException("the channel is gone");
        AdminEvent refused = Begins("ca/CONTOSO-CA");
        _floodControl.Raise(refused);

        Assert.False(_floodControl.WasWritten(refused));

        _sink.ThrowOnWrite = null;
        FillTheWindow();
        AdminEvent heldBack = Begins("ca/FABRIKAM-CA");
        _floodControl.Raise(heldBack);

        Assert.False(_floodControl.WasWritten(heldBack));
    }

    [Fact]
    public void A_condition_raised_again_before_its_refused_clear_is_written_has_no_event_known_as_written_until_one_is()
    {
        AdminEvent began = Begins("ca/CONTOSO-CA");
        _floodControl.Raise(began);
        _sink.ThrowOnWrite = new InvalidOperationException("the channel is gone");
        _floodControl.Clear(Clears("ca/CONTOSO-CA"));
        _sink.ThrowOnWrite = null;

        AdminEvent again = Begins("ca/CONTOSO-CA");
        _floodControl.Raise(again);

        Assert.True(_floodControl.WasWritten(again));
        Assert.False(_floodControl.WasWritten(began));
    }

    private void FillTheWindow()
    {
        for (int index = 0; index < AdminEventFloodControl.CapPerWindow; index++)
        {
            _floodControl.Occur(Occurs($"fill/{index}"));
        }
    }

    private AdminEvent Begins(string condition) => s_begins.Create(Envelope(condition));

    private AdminEvent Escalates(string condition) => s_escalates.Create(Envelope(condition));

    private AdminEvent Clears(string condition) => s_clears.Create(Envelope(condition));

    private AdminEvent Occurs(string condition) => s_occurs.Create(Envelope(condition));

    private AdminEvent Counts(string condition, string count) => s_counts.Create(Envelope(condition), count);

    private AdminEventEnvelope Envelope(string condition) =>
        AdminEventEnvelope.ForOccurrence(condition, _clock.GetUtcNow(), "0123456789abcdef");
}
