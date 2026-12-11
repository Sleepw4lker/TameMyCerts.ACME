using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Time.Testing;
using TameMyCerts.Acme.Domain.Administration;
using TameMyCerts.Acme.Domain.Auditing;
using TameMyCerts.Acme.Domain.Tests.Fakes;

namespace TameMyCerts.Acme.Domain.Tests.Administration;

/// <summary>
/// Admin Event 6206 is a database that stays busy, never one failure: it is raised once requests,
/// Validation attempts or background work have failed on a busy database in each of three clock
/// minutes in a row, and cleared with 6207 once a whole clock minute passes without such a failure
/// (ADR 0009, ADR 0119).
/// </summary>
public sealed class DatabaseBusyMonitorTests
{
    private static readonly DateTimeOffset s_start = new(2026, 12, 5, 8, 0, 0, TimeSpan.Zero);

    private readonly FakeTimeProvider _clock = new(s_start);
    private readonly FakeAdminEventSink _sink = new();
    private readonly CorrelationContext _correlation = new(NullLogger<CorrelationContext>.Instance);
    private readonly AdminEventFloodControl _floodControl;
    private readonly AdminConditionTrackers _trackers;
    private readonly DatabaseBusyMonitor _monitor;

    public DatabaseBusyMonitorTests()
    {
        _floodControl = new AdminEventFloodControl(_sink, _clock, NullLogger<AdminEventFloodControl>.Instance);
        _trackers = new AdminConditionTrackers(_floodControl, _clock);
        _monitor = new DatabaseBusyMonitor(_trackers, _correlation, Reason);
    }

    /// <summary>Stands in for the persistence layer's classification: a <see cref="TimeoutException"/> is busy.</summary>
    private static string? Reason(Exception exception) => exception is TimeoutException ? exception.Message : null;

    private static TimeoutException Busy(string reason = "a lock request timed out") => new(reason);

    /// <summary>A busy failure every <paramref name="every"/>, for <paramref name="count"/> failures, the first at once.</summary>
    private void FailEvery(TimeSpan every, int count)
    {
        for (int failure = 0; failure < count; failure++)
        {
            if (failure > 0)
            {
                _clock.Advance(every);
            }

            Assert.True(_monitor.Record(Busy()));
        }
    }

    [Fact]
    public void A_single_failure_raises_nothing()
    {
        Assert.True(_monitor.Record(Busy()));

        _trackers.Tick();

        Assert.Empty(_sink.Written);
        Assert.False(_floodControl.IsActive(DatabaseBusyMonitor.Condition));
    }

    [Fact]
    public void Failures_in_two_minutes_raise_nothing()
    {
        // Thirty seconds apart for 1:30: many failures, but in two clock minutes.
        FailEvery(TimeSpan.FromSeconds(30), 4);

        Assert.Empty(_sink.Written);
    }

    [Fact]
    public void Failures_in_three_minutes_in_a_row_raise_6206_once_with_their_count_and_the_last_reason()
    {
        using (_correlation.Begin("request-1"))
        {
            Assert.True(_monitor.Record(Busy("chosen as a deadlock victim")));
        }

        _clock.Advance(TimeSpan.FromSeconds(50));
        Assert.True(_monitor.Record(Busy()));
        _clock.Advance(TimeSpan.FromSeconds(50));
        Assert.True(_monitor.Record(Busy()));
        Assert.Empty(_sink.Written);

        _clock.Advance(TimeSpan.FromSeconds(20));

        using (_correlation.Begin("request-4"))
        {
            Assert.True(_monitor.Record(Busy("a command ran past its command timeout")));
        }

        AdminEvent raised = Assert.Single(_sink.Written);
        Assert.Equal(6206, raised.Id);
        Assert.Equal("DatabaseBusy", raised.Name);
        Assert.Equal(AdminEventLevel.Warning, raised.Level);
        Assert.Equal(DatabaseBusyMonitor.Condition, raised.Condition);
        Assert.Equal("2026-12-05T08:00:00Z", raised.Field(AdminFieldNames.Since));
        Assert.Equal("request-4", raised.Field(AdminFieldNames.CorrelationId));
        Assert.Equal("4", raised.Field(AdminFieldNames.Occurrences));
        Assert.Equal("a command ran past its command timeout", raised.Field(AdminFieldNames.Reason));
        Assert.True(_floodControl.IsActive(DatabaseBusyMonitor.Condition));

        // Further failures while it lasts write nothing more.
        FailEvery(TimeSpan.FromSeconds(10), 5);
        _trackers.Tick();
        Assert.Single(_sink.Written);
    }

    [Fact]
    public void A_minute_without_a_failure_starts_the_count_afresh()
    {
        // 8:00:00, 8:00:50 and 8:01:40; then nothing in 8:02.
        FailEvery(TimeSpan.FromSeconds(50), 3);
        _clock.Advance(TimeSpan.FromSeconds(80));

        // 8:03:00, 8:03:50 and 8:04:40: five minutes since the first, but the quiet minute broke the run.
        FailEvery(TimeSpan.FromSeconds(50), 3);

        Assert.Empty(_sink.Written);
    }

    [Fact]
    public void The_condition_clears_with_6207_at_the_first_measurement_after_a_whole_minute_without_a_failure()
    {
        // The last at 8:02:00; 8:03 passes without one.
        FailEvery(TimeSpan.FromSeconds(30), 5);
        Assert.True(_floodControl.IsActive(DatabaseBusyMonitor.Condition));

        _clock.Advance(TimeSpan.FromSeconds(119));
        _trackers.Tick();
        Assert.Single(_sink.Written);

        _clock.Advance(TimeSpan.FromSeconds(1));
        _trackers.Tick();

        Assert.Equal([6206, 6207], _sink.Written.Select(written => written.Id));
        AdminEvent cleared = _sink.Written[1];
        Assert.Equal("DatabaseNoLongerBusy", cleared.Name);
        Assert.Equal(AdminEventLevel.Information, cleared.Level);
        Assert.Equal("2026-12-05T08:00:00Z", cleared.Field(AdminFieldNames.Since));
        Assert.Equal("5", cleared.Field(AdminFieldNames.Occurrences));
        Assert.False(_floodControl.IsActive(DatabaseBusyMonitor.Condition));

        // Cleared once: the next measurement writes nothing.
        _trackers.Tick();
        Assert.Equal(2, _sink.Written.Count);
    }

    [Fact]
    public void A_client_coming_back_after_Retry_After_stays_in_the_run()
    {
        // One failure every 61 seconds, as a client honouring a Retry-After of 60 seconds makes them.
        FailEvery(TimeSpan.FromSeconds(61), 3);

        Assert.Equal(6206, Assert.Single(_sink.Written).Id);
    }

    [Fact]
    public void Another_failure_is_not_counted()
    {
        Assert.False(_monitor.Record(new InvalidOperationException("a defect")));

        FailEvery(TimeSpan.FromSeconds(50), 2);
        _clock.Advance(TimeSpan.FromSeconds(50));
        Assert.False(_monitor.Record(new InvalidOperationException("a defect")));

        Assert.Empty(_sink.Written);
    }

    [Fact]
    public void A_measurement_with_nothing_recorded_writes_nothing()
    {
        _trackers.Tick();
        _clock.Advance(TimeSpan.FromMinutes(5));
        _trackers.Tick();

        Assert.Empty(_sink.Written);
    }
}
