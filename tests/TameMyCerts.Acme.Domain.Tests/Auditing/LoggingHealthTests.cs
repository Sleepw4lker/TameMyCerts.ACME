using Microsoft.Extensions.Time.Testing;
using TameMyCerts.Acme.Domain.Auditing;

namespace TameMyCerts.Acme.Domain.Tests.Auditing;

/// <summary>Each sink reports the outcome of its last real write; a success after a failure clears the degradation.</summary>
public sealed class LoggingHealthTests
{
    private readonly FakeTimeProvider _clock = new(new DateTimeOffset(2026, 3, 1, 12, 0, 0, TimeSpan.Zero));

    [Fact]
    public void Nothing_is_degraded_before_anything_has_been_written()
    {
        LoggingHealth health = new(_clock);

        Assert.False(health.IsDegraded);
        Assert.False(health.AuditSink.IsDegraded);
        Assert.Null(health.AuditSink.LastSucceededAt);
        Assert.Null(health.AuditSink.LastFailedAt);
        Assert.Null(health.AuditSink.LastFailure);
    }

    [Fact]
    public void A_failure_degrades_the_sink_until_the_next_success()
    {
        LoggingHealth health = new(_clock);

        health.AuditSink.RecordFailure("the channel is not registered");

        Assert.True(health.IsDegraded);
        Assert.Equal(_clock.GetUtcNow(), health.AuditSink.LastFailedAt);
        Assert.Equal("the channel is not registered", health.AuditSink.LastFailure);

        _clock.Advance(TimeSpan.FromSeconds(1));
        health.AuditSink.RecordSuccess();

        Assert.False(health.IsDegraded);
        Assert.Equal(_clock.GetUtcNow(), health.AuditSink.LastSucceededAt);
        Assert.Equal("the channel is not registered", health.AuditSink.LastFailure);
    }

    [Fact]
    public void A_sink_knows_whether_anything_has_ever_been_written_through_it()
    {
        // Readiness says so in words rather than reporting a clean sink on no evidence, and a
        // sink that has written once never goes back to saying nothing has.
        LoggingHealth health = new(_clock);

        Assert.True(health.AuditSink.HasNeverWritten);
        Assert.True(health.DiagnosticLog.HasNeverWritten);

        health.AuditSink.RecordFailure("the channel is not registered");
        health.DiagnosticLog.RecordSuccess();

        Assert.False(health.AuditSink.HasNeverWritten);
        Assert.False(health.DiagnosticLog.HasNeverWritten);
    }

    [Fact]
    public void A_failure_in_the_same_instant_as_a_success_counts_as_the_later_outcome()
    {
        LoggingHealth health = new(_clock);

        health.DiagnosticLog.RecordSuccess();
        health.DiagnosticLog.RecordFailure("disk full");

        Assert.True(health.DiagnosticLog.IsDegraded);
        Assert.True(health.IsDegraded);
    }
}
