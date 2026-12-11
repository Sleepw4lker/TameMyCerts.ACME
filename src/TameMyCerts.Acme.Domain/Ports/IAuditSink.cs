using TameMyCerts.Acme.Domain.Auditing;

namespace TameMyCerts.Acme.Domain.Ports;

/// <summary>
/// Where Audit Events are written — the Windows Event Log channel in a deployment, a fake in tests.
/// </summary>
/// <remarks>
/// This is a port of our own rather than a use of the general logging abstraction, because ADR 0009
/// requires that a failure to audit never fails the operation being audited, and the in-box Event
/// Log logging provider catches only one exception type and lets the rest propagate into calling
/// code. Callers reach the sink through <see cref="Domain.Auditing.GuardedAuditSink"/>, which holds
/// that guarantee.
/// </remarks>
public interface IAuditSink
{
    /// <summary>
    /// Writes one Audit Event. An implementation may throw; callers go through
    /// <see cref="Domain.Auditing.GuardedAuditSink"/>, which keeps that from reaching the operation being audited.
    /// </summary>
    void Write(AuditEvent auditEvent);
}
