using TameMyCerts.Acme.Domain.Auditing;

namespace TameMyCerts.Acme.Domain.Administration;

/// <summary>
/// One row of the Admin Event scheme: what an Admin Event with this identifier is, how it is
/// surfaced, and exactly which fields it carries, in order.
/// </summary>
/// <remarks>
/// The field list is the payload's shape. The provider declares the same shape in the committed
/// manifest, and a test holds the two together; a change to it bumps the event's version rather
/// than its identifier (ADR 0023).
/// </remarks>
/// <param name="Id">The permanent identifier, 6000 to 6999.</param>
/// <param name="Name">The permanent name.</param>
/// <param name="Level">Information for a clear, Warning or Error for a condition.</param>
/// <param name="OwnFieldNames">The fields after the common envelope, in order.</param>
public sealed record AdminEventDefinition(
    int Id,
    string Name,
    AdminEventLevel Level,
    IReadOnlyList<string> OwnFieldNames)
{
    /// <summary>Every field, envelope first, in the order the payload carries them.</summary>
    public IReadOnlyList<string> FieldNames => [.. AdminFieldNames.Envelope, .. OwnFieldNames];

    /// <summary>
    /// A condition's key: the condition's name, usually that of the event that raises it, then what
    /// it is about, each part after a slash, such as <c>CertificationAuthorityCannotBeReached/CONTOSO-CA</c>.
    /// Keys are as permanent as the field names, since a collector pairs events by them.
    /// </summary>
    /// <param name="name">The condition's name.</param>
    /// <param name="parts">What the condition is about, outermost first.</param>
    public static string ConditionKey(string name, params string[] parts) => string.Join('/', [name, .. parts]);

    /// <summary>
    /// Builds the event. The values must be given for exactly the event's own fields, in order;
    /// anything else is a programming error and says so, since a payload of the wrong shape would
    /// be refused by the channel and lost.
    /// </summary>
    /// <exception cref="ArgumentException">The values do not match the event's own fields, or the condition has no key.</exception>
    public AdminEvent Create(AdminEventEnvelope envelope, params string[] ownValues)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(envelope.Condition);

        if (ownValues.Length != OwnFieldNames.Count)
        {
            throw new ArgumentException(
                $"Admin Event {Id} {Name} carries {OwnFieldNames.Count} fields of its own ({string.Join(", ", OwnFieldNames)}); {ownValues.Length} values were given.",
                nameof(ownValues));
        }

        List<AuditField> fields =
        [
            new(AdminFieldNames.CorrelationId, envelope.CorrelationId),
            new(AdminFieldNames.SampleIds, string.Join(' ', envelope.SampleIds)),
            new(AdminFieldNames.Since, EventFieldValues.Timestamp(envelope.Since.UtcDateTime)),
            new(AdminFieldNames.Condition, envelope.Condition),
        ];

        for (int index = 0; index < ownValues.Length; index++)
        {
            fields.Add(new AuditField(OwnFieldNames[index], ownValues[index]));
        }

        return new AdminEvent(Id, Name, Level, fields);
    }
}
