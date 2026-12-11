using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Time.Testing;
using TameMyCerts.Acme.Domain.Auditing;
using TameMyCerts.Acme.Domain.Tests.Fakes;

namespace TameMyCerts.Acme.Domain.Tests.Auditing;

public sealed class GuardedAuditSinkTests
{
    private static readonly AuditEvent s_anyAuditEvent = AuditEvents.ServiceStartedEvent(
        AuditEnvelope.ForService("startup"),
        "1.2.3",
        "Windows",
        "BaseUrl=https://acme.example.test",
        publishedTemplateCount: 1);

    private readonly FakeAuditSink _inner = new();
    private readonly LoggingHealth _health = new(new FakeTimeProvider());

    private GuardedAuditSink Sink => new(_inner, _health, NullLogger<GuardedAuditSink>.Instance);

    [Fact]
    public void Passes_the_Audit_Event_to_the_sink_and_records_the_success()
    {
        Sink.Write(s_anyAuditEvent);

        Assert.Equal([s_anyAuditEvent], _inner.Written);
        Assert.False(_health.AuditSink.IsDegraded);
        Assert.NotNull(_health.AuditSink.LastSucceededAt);
    }

    [Fact]
    public void Swallows_a_failure_to_write_rather_than_failing_the_operation_it_describes()
    {
        // ADR 0009: by the time an issuance is audited the certificate already exists at the
        // Certification Authority. Refusing the response to protect the audit trail would leave a
        // certificate with no Issuance Record, which ADR 0004 makes permanently unrevokable — so
        // the guard damages the audit trail rather than the thing the trail is about.
        _inner.ThrowOnWrite = new InvalidOperationException("the channel is not registered");

        Sink.Write(s_anyAuditEvent);

        Assert.True(_health.AuditSink.IsDegraded);
        Assert.Equal("Audit Event 5000 ServiceStarted: the channel is not registered", _health.AuditSink.LastFailure);
    }

    [Fact]
    public void A_failure_of_one_event_is_recorded_in_the_audit_trail_itself_when_the_sink_still_writes()
    {
        // The event's own fault — a payload the channel refuses — must not vanish silently: the
        // trail says that something was lost, with the identifier of what.
        _inner.ThrowOnWriteOf = s_anyAuditEvent.Id;
        _inner.ThrowOnWrite = new ArgumentException("payload too large");

        Sink.Write(s_anyAuditEvent);

        AuditEvent recorded = Assert.Single(_inner.Written);
        Assert.Equal(AuditEvents.AuditWriteFailed.Id, recorded.Id);
        Assert.Equal("5000", recorded.Field(AuditFieldNames.FailedEventId));
        Assert.Equal("ServiceStarted", recorded.Field(AuditFieldNames.FailedEventName));
        Assert.Equal("payload too large", recorded.Field(AuditFieldNames.Error));
        Assert.Equal("startup", recorded.Field(AuditFieldNames.CorrelationId));
    }

    [Fact]
    public void Recording_the_loss_is_tried_once_and_its_own_failure_is_only_logged()
    {
        _inner.ThrowOnWrite = new InvalidOperationException("the channel is not registered");

        Sink.Write(s_anyAuditEvent);

        Assert.Empty(_inner.Written);
        Assert.Equal(2, _inner.Attempts);
    }

    [Fact]
    public void Tells_the_Diagnostic_Log_of_the_failed_write_and_of_the_loss_that_could_not_be_recorded()
    {
        RecordingLogger<GuardedAuditSink> logger = new();
        _inner.ThrowOnWrite = new InvalidOperationException("the channel is not registered");

        new GuardedAuditSink(_inner, _health, logger).Write(s_anyAuditEvent);

        Assert.Equal(
            [
                (LogLevel.Error, "Failed to write Audit Event 5000 ServiceStarted. The operation it describes is unaffected."),
                (LogLevel.Error, "The audit sink is not writing at all: recording the loss of Audit Event 5000 failed too."),
            ],
            logger.Entries);
    }

    [Fact]
    public void A_loss_record_that_fails_is_not_escalated_into_another_loss_record()
    {
        _inner.ThrowOnWrite = new InvalidOperationException("the channel is not registered");

        Sink.Write(AuditEvents.AuditWriteFailedEvent(AuditEnvelope.ForService("x"), s_anyAuditEvent, "earlier"));

        Assert.Equal(1, _inner.Attempts);
    }

    [Fact]
    public void An_event_without_a_correlation_identifier_is_recorded_under_the_placeholder()
    {
        _inner.ThrowOnWriteOf = 4242;
        _inner.ThrowOnWrite = new ArgumentException("refused");

        Sink.Write(new AuditEvent(4242, "Unknown", AuditEventSeverity.Informational, []));

        Assert.Equal("-", Assert.Single(_inner.Written).Field(AuditFieldNames.CorrelationId));
    }
}
