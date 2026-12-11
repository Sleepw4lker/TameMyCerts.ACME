namespace TameMyCerts.Acme.Domain.Auditing;

/// <summary>
/// A record of a state change affecting certificate trust, Account identity, or the set of
/// Published Templates the ACME Server exposes — complete enough on its own to reconstruct what
/// happened, without reference to the Diagnostic Log.
/// </summary>
/// <param name="Id">
/// The event's identifier. Identifiers are a compatibility surface: once an administrator builds an
/// alert on one, changing its meaning breaks them silently, so they are append-only and permanent
/// (ADR 0023). <see cref="AuditEvents"/> allocates them, in blocks per family, and
/// <c>docs/operations/audit-events.md</c> is the table that is their authority.
/// </param>
/// <param name="Name">The event's name, which the Event Log shows as its task.</param>
/// <param name="Severity">How the event is surfaced. Severity marks the actionable events.</param>
/// <param name="Fields">
/// The payload, as named fields rather than prose, so that a collector can filter on a value
/// instead of running a regular expression over a sentence. The first fields are always the
/// common envelope (<see cref="AuditEnvelope"/>), then the event's own.
/// </param>
public sealed record AuditEvent(
    int Id,
    string Name,
    AuditEventSeverity Severity,
    IReadOnlyList<AuditField> Fields)
{
    /// <summary>The value of the named field, or null when the event carries no such field.</summary>
    public string? Field(string name) =>
        Fields.FirstOrDefault(field => string.Equals(field.Name, name, StringComparison.Ordinal))?.Value;
}
