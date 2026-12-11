using System.Globalization;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Time.Testing;
using TameMyCerts.Acme.Domain.Administration;
using TameMyCerts.Acme.Domain.Auditing;
using TameMyCerts.Acme.Domain.Tests.Fakes;

namespace TameMyCerts.Acme.Domain.Tests.Administration;

/// <summary>
/// An exception nothing handled is a defect, reported as Admin Event 6590 once a day per exception
/// type, counting the occurrences in between, so that a caller who can make requests fail cannot
/// fill the channel, and cleared with 6591 once a day passes without another (ADR 0009).
/// </summary>
public sealed class UnhandledExceptionReporterTests
{
    private static readonly DateTimeOffset s_start = new(2026, 12, 5, 8, 0, 0, TimeSpan.Zero);

    private readonly FakeTimeProvider _clock = new(s_start);
    private readonly FakeAdminEventSink _sink = new();
    private readonly AdminEventFloodControl _floodControl;
    private readonly AdminConditionTrackers _trackers;
    private readonly UnhandledExceptionReporter _reporter;

    public UnhandledExceptionReporterTests()
    {
        _floodControl = new AdminEventFloodControl(_sink, _clock, NullLogger<AdminEventFloodControl>.Instance);
        _trackers = new AdminConditionTrackers(_floodControl, _clock);
        _reporter = new UnhandledExceptionReporter(_trackers);
    }

    [Fact]
    public void The_first_exception_of_a_type_is_written_at_once_with_its_correlation_and_one_occurrence()
    {
        _reporter.Report(new InvalidOperationException("broken"), UnhandledExceptionReporter.RequestOperation, "0HNTEST:00000001");

        AdminEvent written = Assert.Single(_sink.Written);
        Assert.Equal(6590, written.Id);
        Assert.Equal("UnhandledExceptionsThrown", written.Name);
        Assert.Equal(AdminEventLevel.Warning, written.Level);
        Assert.Equal("UnhandledExceptionsThrown/System.InvalidOperationException", written.Condition);
        Assert.Equal("0HNTEST:00000001", written.Field(AdminFieldNames.CorrelationId));
        Assert.Equal("2026-12-05T08:00:00Z", written.Field(AdminFieldNames.Since));
        Assert.Equal("System.InvalidOperationException", written.Field(AdminFieldNames.ExceptionType));
        Assert.Equal("request", written.Field(AdminFieldNames.Operation));
        Assert.Equal("1", written.Field(AdminFieldNames.Occurrences));
    }

    [Fact]
    public void No_exception_is_a_programming_error_refused_before_anything_is_counted()
    {
        Assert.Throws<ArgumentNullException>(() => _reporter.Report(null!, UnhandledExceptionReporter.RequestOperation, "c1"));
        Assert.Empty(_sink.Written);
    }

    [Fact]
    public void A_type_recurring_within_a_day_is_not_written_again_and_its_next_event_counts_every_occurrence_since()
    {
        _reporter.Report(new InvalidOperationException("first"), UnhandledExceptionReporter.RequestOperation, "c1");

        for (int occurrence = 0; occurrence < 100; occurrence++)
        {
            _clock.Advance(TimeSpan.FromMinutes(10));
            _reporter.Report(new InvalidOperationException("again"), UnhandledExceptionReporter.RequestOperation, $"c-{occurrence}");
        }

        Assert.Single(_sink.Written);

        // 100 occurrences over 16 h 40 min; the next one after a day since the first is written.
        DateTimeOffset firstUncounted = s_start.AddMinutes(10);
        _clock.SetUtcNow(s_start.AddHours(24));
        _reporter.Report(new InvalidOperationException("a day later"), UnhandledExceptionReporter.ValidationOperation, "c-day");

        Assert.Equal(2, _sink.Written.Count);
        AdminEvent repeated = _sink.Written[1];
        Assert.Equal("101", repeated.Field(AdminFieldNames.Occurrences));
        Assert.Equal("c-day", repeated.Field(AdminFieldNames.CorrelationId));
        Assert.Equal("validation", repeated.Field(AdminFieldNames.Operation));
        Assert.Equal(AuditEvents.Timestamp(firstUncounted.UtcDateTime), repeated.Field(AdminFieldNames.Since));
    }

    [Fact]
    public void Each_exception_type_is_a_condition_of_its_own()
    {
        _reporter.Report(new InvalidOperationException("one"), UnhandledExceptionReporter.RequestOperation, "c1");
        _reporter.Report(new ArgumentException("two"), UnhandledExceptionReporter.RequestOperation, "c2");
        _reporter.Report(new InvalidOperationException("three"), UnhandledExceptionReporter.RequestOperation, "c3");

        Assert.Equal(
            ["System.InvalidOperationException", "System.ArgumentException"],
            _sink.Written.Select(written => written.Field(AdminFieldNames.ExceptionType)));
        Assert.True(_floodControl.IsActive(UnhandledExceptionReporter.ConditionOf("System.ArgumentException")));
    }

    [Fact]
    public void A_write_that_failed_keeps_its_occurrences_for_the_next_one_and_never_throws()
    {
        _sink.ThrowOnWrite = new InvalidOperationException("the channel is gone");

        _reporter.Report(new FormatException("one"), UnhandledExceptionReporter.RequestOperation, "c1");
        _reporter.Report(new FormatException("two"), UnhandledExceptionReporter.RequestOperation, "c2");
        _sink.ThrowOnWrite = null;
        _clock.Advance(TimeSpan.FromMinutes(1));
        _reporter.Report(new FormatException("three"), UnhandledExceptionReporter.RequestOperation, "c3");

        AdminEvent written = Assert.Single(_sink.Written);
        Assert.Equal("3", written.Field(AdminFieldNames.Occurrences));
        Assert.Equal("2026-12-05T08:00:00Z", written.Field(AdminFieldNames.Since));
        Assert.Equal("c3", written.Field(AdminFieldNames.CorrelationId));
    }

    [Fact]
    public void The_condition_clears_with_6591_once_a_day_passes_without_another_exception_of_its_type_and_not_before()
    {
        _reporter.Report(new InvalidOperationException("broken"), UnhandledExceptionReporter.RequestOperation, "c1");
        string condition = UnhandledExceptionReporter.ConditionOf("System.InvalidOperationException");

        _clock.Advance(UnhandledExceptionReporter.QuietPeriod - TimeSpan.FromTicks(1));
        Assert.False(_trackers.Tick());
        Assert.Single(_sink.Written);
        Assert.True(_floodControl.IsActive(condition));

        _clock.Advance(TimeSpan.FromTicks(1));
        Assert.True(_trackers.Tick());

        Assert.Equal(2, _sink.Written.Count);
        AdminEvent cleared = _sink.Written[1];
        Assert.Equal(6591, cleared.Id);
        Assert.Equal("UnhandledExceptionsSubsided", cleared.Name);
        Assert.Equal(AdminEventLevel.Information, cleared.Level);
        Assert.Equal(condition, cleared.Condition);
        Assert.Equal("2026-12-05T08:00:00Z", cleared.Field(AdminFieldNames.Since));
        Assert.Equal("System.InvalidOperationException", cleared.Field(AdminFieldNames.ExceptionType));
        Assert.Equal("0", cleared.Field(AdminFieldNames.Occurrences));
        Assert.Equal(CorrelationContext.None, cleared.Field(AdminFieldNames.CorrelationId));
        Assert.False(_floodControl.IsActive(condition));

        // Cleared and forgotten: nothing further, not even the daily repeat.
        _clock.Advance(TimeSpan.FromDays(2));
        Cycle();
        Assert.Equal(2, _sink.Written.Count);
    }

    [Fact]
    public void The_clear_counts_the_occurrences_no_written_event_counted()
    {
        _reporter.Report(new InvalidOperationException("0 h"), UnhandledExceptionReporter.RequestOperation, "c0");
        _clock.SetUtcNow(s_start.AddHours(1));
        _reporter.Report(new InvalidOperationException("1 h"), UnhandledExceptionReporter.RequestOperation, "c1");

        // The flush's repeat at 24 h is refused by the channel; a day after the last occurrence, the
        // clear counts it, with the Since of the one 6590 that was written.
        _sink.ThrowOnWrite = new InvalidOperationException("the channel is gone");
        _clock.SetUtcNow(s_start.AddHours(24));
        Cycle();
        _sink.ThrowOnWrite = null;
        _clock.SetUtcNow(s_start.AddHours(25));
        Cycle();

        Assert.Equal(
            [(6590, "1", 0), (6591, "1", 0)],
            _sink.Written.Select(written => (written.Id, written.Field(AdminFieldNames.Occurrences), HoursAfterStart(written.Field(AdminFieldNames.Since)))));
    }

    /// <summary>A background cycle: the condition trackers' tick, then the flood control's flush, which is the cycle's last unit.</summary>
    private void Cycle()
    {
        _trackers.Tick();
        _floodControl.FlushSuppressed();
    }

    private static int HoursAfterStart(string? since) =>
        (int)(DateTimeOffset.Parse(since!, CultureInfo.InvariantCulture) - s_start).TotalHours;
}
