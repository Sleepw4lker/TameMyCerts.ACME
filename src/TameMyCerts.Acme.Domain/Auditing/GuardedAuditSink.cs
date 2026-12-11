using Microsoft.Extensions.Logging;
using TameMyCerts.Acme.Domain.Ports;

namespace TameMyCerts.Acme.Domain.Auditing;

/// <summary>
/// Wraps the audit sink so that auditing never fails the operation it describes (ADR 0009).
/// </summary>
/// <remarks>
/// <para>
/// By the time an issuance is audited the certificate already exists at the Certification
/// Authority. Failing the response to protect the audit trail would produce a certificate with no
/// Issuance Record, which ADR 0004 then makes permanently unrevokable through ACME — damaging the
/// very thing the record is about.
/// </para>
/// <para>
/// A failure to write is escalated three ways: to the Diagnostic Log at error level, to
/// <see cref="LoggingHealth"/> so that readiness reports the sink degraded, and — once — as an
/// <see cref="AuditEvents.AuditWriteFailed"/> event through the same sink, which records in the
/// audit trail itself that something was lost when the failure was the event's rather than the
/// channel's. That one is not escalated again when it fails too.
/// </para>
/// </remarks>
public sealed partial class GuardedAuditSink(IAuditSink inner, LoggingHealth health, ILogger<GuardedAuditSink> logger) : IAuditSink
{
    /// <summary>
    /// Writes the event through the inner sink and records the outcome in <see cref="LoggingHealth"/>.
    /// Never throws: a failure is logged, recorded, and itself audited once.
    /// </summary>
    public void Write(AuditEvent auditEvent)
    {
        try
        {
            inner.Write(auditEvent);
            health.AuditSink.RecordSuccess();
        }
        catch (Exception exception)
        {
            LogWriteFailed(logger, exception, auditEvent.Id, auditEvent.Name);
            health.AuditSink.RecordFailure($"Audit Event {auditEvent.Id} {auditEvent.Name}: {exception.Message}");

            if (auditEvent.Id != AuditEvents.AuditWriteFailed.Id)
            {
                RecordTheLoss(auditEvent, exception);
            }
        }
    }

    private void RecordTheLoss(AuditEvent failed, Exception exception)
    {
        try
        {
            inner.Write(AuditEvents.AuditWriteFailedEvent(
                AuditEnvelope.ForService(failed.Field(AuditFieldNames.CorrelationId) ?? CorrelationContext.None),
                failed,
                exception.Message));
        }
        catch (Exception secondFailure)
        {
            LogLossNotRecorded(logger, secondFailure, failed.Id);
        }
    }

    [LoggerMessage(
        Level = LogLevel.Error,
        Message = "Failed to write Audit Event {AuditEventId} {AuditEventName}. The operation it describes is unaffected.")]
    private static partial void LogWriteFailed(ILogger logger, Exception exception, int auditEventId, string auditEventName);

    [LoggerMessage(
        Level = LogLevel.Error,
        Message = "The audit sink is not writing at all: recording the loss of Audit Event {AuditEventId} failed too.")]
    private static partial void LogLossNotRecorded(ILogger logger, Exception exception, int auditEventId);
}
