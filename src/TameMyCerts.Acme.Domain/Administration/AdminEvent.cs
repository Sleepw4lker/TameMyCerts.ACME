using TameMyCerts.Acme.Domain.Auditing;

namespace TameMyCerts.Acme.Domain.Administration;

/// <summary>
/// A record of a condition an administrator must act on, or of its end, written to the
/// <c>TameMyCerts-ACME/Admin</c> channel (ADR 0009). Built by <see cref="AdminEventDefinition.Create"/>
/// and written through <see cref="AdminEventFloodControl"/>, never straight to the sink.
/// </summary>
/// <param name="Id">
/// The event's identifier, in the range 6000 to 6999 by area (<see cref="AdminEvents"/>);
/// append-only and permanent, as an Audit Event's is (ADR 0023).
/// </param>
/// <param name="Name">The event's permanent name.</param>
/// <param name="Level">How the event is surfaced.</param>
/// <param name="Fields">The payload as named fields, the envelope (<see cref="AdminFieldNames.Envelope"/>) first.</param>
public sealed record AdminEvent(
    int Id,
    string Name,
    AdminEventLevel Level,
    IReadOnlyList<AuditField> Fields)
{
    /// <summary>The condition's key, which the flood control keeps its state by.</summary>
    public string Condition => Field(AdminFieldNames.Condition) ?? string.Empty;

    /// <summary>The value of the named field, or null when the event carries no such field.</summary>
    public string? Field(string name) =>
        Fields.FirstOrDefault(field => string.Equals(field.Name, name, StringComparison.Ordinal))?.Value;
}
