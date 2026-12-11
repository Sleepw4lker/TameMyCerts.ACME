namespace TameMyCerts.Acme.Domain.Auditing;

/// <summary>
/// One row of the identifier scheme: what an Audit Event with this identifier is, how it is
/// surfaced, its outcome in one word, and exactly which fields it carries, in order.
/// </summary>
/// <remarks>
/// The field list is the payload's shape. The Windows Event Log sink declares the same shape in
/// the committed manifest, and a test holds the two together; a change to it bumps the event's
/// version rather than its identifier (ADR 0023).
/// </remarks>
/// <param name="Id">The permanent identifier.</param>
/// <param name="Name">The permanent name, shown as the event's task.</param>
/// <param name="Severity">Information, Warning or Error, by the rule that Error means an administrator must act on this server.</param>
/// <param name="Outcome">The outcome every event of this kind reports, in one word: an event records one state change, so it has one.</param>
/// <param name="OwnFieldNames">The fields after the common envelope, in order.</param>
public sealed record AuditEventDefinition(
    int Id,
    string Name,
    AuditEventSeverity Severity,
    string Outcome,
    IReadOnlyList<string> OwnFieldNames)
{
    /// <summary>Every field, envelope first, in the order the payload carries them.</summary>
    public IReadOnlyList<string> FieldNames => [.. AuditFieldNames.Envelope, .. OwnFieldNames];

    /// <summary>
    /// Builds the event. The values must be given for exactly the event's own fields, in order;
    /// anything else is a programming error and says so, since a payload of the wrong shape
    /// would be refused by the channel and lost.
    /// </summary>
    public AuditEvent Create(AuditEnvelope envelope, params string[] ownValues)
    {
        if (ownValues.Length != OwnFieldNames.Count)
        {
            throw new ArgumentException(
                $"Audit Event {Id} {Name} carries {OwnFieldNames.Count} fields of its own ({string.Join(", ", OwnFieldNames)}); {ownValues.Length} values were given.",
                nameof(ownValues));
        }

        List<AuditField> fields =
        [
            new(AuditFieldNames.CorrelationId, envelope.CorrelationId),
            new(AuditFieldNames.CertificationAuthority, envelope.CertificationAuthority),
            new(AuditFieldNames.CertificateTemplate, envelope.CertificateTemplate),
            new(AuditFieldNames.CertificateTemplateOid, envelope.CertificateTemplateOid),
            new(AuditFieldNames.AccountThumbprint, envelope.AccountThumbprint),
            new(AuditFieldNames.AccountId, envelope.AccountId),
            new(AuditFieldNames.Outcome, Outcome),
        ];

        for (int index = 0; index < ownValues.Length; index++)
        {
            fields.Add(new AuditField(OwnFieldNames[index], ownValues[index]));
        }

        return new AuditEvent(Id, Name, Severity, fields);
    }
}
