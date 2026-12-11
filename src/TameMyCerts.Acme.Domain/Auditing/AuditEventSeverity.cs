namespace TameMyCerts.Acme.Domain.Auditing;

/// <summary>
/// How an Audit Event is surfaced to an administrator. Severity marks the actionable events; it is
/// not what decides whether something is audited at all (ADR 0023).
/// </summary>
public enum AuditEventSeverity
{
    /// <summary>A state change worth recording that needs nobody to act.</summary>
    Informational,

    /// <summary>Something was refused or lost that may deserve a look, but no administrator has to act on this server.</summary>
    Warning,

    /// <summary>An administrator must act on this server.</summary>
    Error,
}
