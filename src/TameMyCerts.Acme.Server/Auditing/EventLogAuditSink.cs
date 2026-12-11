using System.ComponentModel;
using System.Diagnostics.Tracing;
using TameMyCerts.Acme.Domain.Auditing;
using TameMyCerts.Acme.Domain.Ports;

namespace TameMyCerts.Acme.Server.Auditing;

/// <summary>
/// The audit sink a deployment runs on: writes each Audit Event to the Operational channel with the
/// descriptor the schema declares for its identifier, directly to Event Tracing for Windows
/// (ADR 0027), through <see cref="ProviderEventWriter"/>.
/// </summary>
/// <remarks>
/// <para>
/// This is the ACME Server's own port onto the Event Log, never the general logging abstraction
/// (ADR 0009): the in-box Event Log logging provider catches only one exception type, lets the
/// rest propagate into calling code, chunks oversized messages into several unrelated events, and
/// defaults to a level that would drop every Information-tier event in the scheme.
/// </para>
/// <para>
/// A write is refused here, loudly, when nothing is listening — an ETW write with no session
/// enabled is a silent success, which is exactly what an unregistered channel looks like — or
/// when the event is not one the provider declares, or its fields are not the ones declared: the
/// channel would otherwise render a payload of the wrong shape as garbage, or nothing.
/// <see cref="GuardedAuditSink"/> turns the refusal into a Diagnostic Log error, degraded health
/// and a loss record rather than a failed operation.
/// </para>
/// </remarks>
public sealed class EventLogAuditSink(IAuditEventTransport transport) : IAuditSink
{
    /// <inheritdoc/>
    /// <exception cref="ArgumentException">
    /// The event is not one the provider declares for the Operational channel, or its fields are not the ones declared.
    /// </exception>
    /// <exception cref="InvalidOperationException">Nothing is listening to the provider.</exception>
    /// <exception cref="Win32Exception">Event Tracing for Windows refused the write.</exception>
    public void Write(AuditEvent auditEvent)
    {
        AuditEvent normalized = AuditEventValidation.Normalize(auditEvent);

        ProviderEventWriter.Write(transport, EventChannel.Operational, "Audit Event", normalized.Id, normalized.Name, normalized.Fields);
    }
}
