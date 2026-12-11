using TameMyCerts.Acme.Domain;
using TameMyCerts.Acme.Domain.Auditing;

namespace TameMyCerts.Acme.Server.Auditing;

/// <summary>
/// What every Audit Event is held to before a write is attempted, so that the channel never
/// refuses one for a reason we could have seen, and so that what lands there survives export.
/// </summary>
/// <remarks>
/// <list type="bullet">
/// <item>The identifier must fit sixteen bits: the number an analyst sees is then the number in the documentation, in every consumer (ADR 0023).</item>
/// <item>The whole payload is held to <see cref="MaximumPayloadBytes"/>, inside the 64 KB one ETW event can carry, rather than the event being refused and lost. Over that budget the longest fields are cut first, all to the same length and with the cut marked; shorter fields are never touched (ADR 0027).</item>
/// <item>Tabs, commas and line breaks are replaced in every field, because Event Log exports are delimited, line-oriented files and a field must survive one intact.</item>
/// <item>Embedded nulls are removed: a UTF-16 string on the wire ends at the first one, silently.</item>
/// <item>Every other control, separator and format character, the Unicode line separators and the bidi controls included, is written as a visible escape (<see cref="UntrustedText.Neutralise"/>), so that a field cannot hide, rewrite or reorder what an analyst reads.</item>
/// <item>No cut splits a surrogate pair in half.</item>
/// </list>
/// The <c>%n</c> insertion syntax lives only in the manifest's message templates, which are ours;
/// field values are substituted into them and never re-parsed, so a value with a percent sign in
/// it — an IPv6 zone index, a percentage — renders as written and needs no escaping.
/// </remarks>
public static class AuditEventValidation
{
    /// <summary>
    /// The largest Audit Event identifier: sixteen bits, so that every consumer shows the same
    /// number (ADR 0023).
    /// </summary>
    public const int MaximumEventId = 0xFFFF;

    /// <summary>
    /// The bytes an event's payload may take: 60 KiB of the 64 KB an ETW event is limited to, which
    /// leaves about 4 KB for the buffer and event headers and the user SID the channel adds.
    /// </summary>
    public const int MaximumPayloadBytes = 61440;

    /// <summary>Appended to a field cut to fit <see cref="MaximumPayloadBytes"/>, so a reader knows there was more.</summary>
    public const string TruncationMarker = " [truncated]";

    /// <summary>
    /// Returns the event with every field fit for the channel and the whole within
    /// <see cref="MaximumPayloadBytes"/>, or throws when the identifier could never be.
    /// </summary>
    public static AuditEvent Normalize(AuditEvent auditEvent)
    {
        if (auditEvent.Id is < 1 or > MaximumEventId)
        {
            throw new ArgumentOutOfRangeException(
                nameof(auditEvent),
                auditEvent.Id,
                $"An Audit Event identifier must be between 1 and {MaximumEventId} to appear identically in every consumer.");
        }

        return auditEvent with { Fields = NormalizeFields(auditEvent.Fields) };
    }

    /// <summary>
    /// Returns the fields of an event of either channel fit for it and together within
    /// <see cref="MaximumPayloadBytes"/>. An Admin Event is held to the same rules as an Audit Event;
    /// its identifier is checked by the schema, which declares none outside 6000 to 6999.
    /// </summary>
    public static IReadOnlyList<AuditField> NormalizeFields(IReadOnlyList<AuditField> fields)
    {
        string[] values = [.. fields.Select(field => NormalizeValue(field.Value))];
        int level = FieldLengthLimit([.. values.Select(value => value.Length)]);

        return [.. fields.Select((field, index) => field with { Value = Fit(values[index], level) })];
    }

    /// <summary>One field's value, made safe for a delimited export and for a reader. Its length is the event's concern.</summary>
    public static string NormalizeValue(string value) =>
        UntrustedText.Neutralise(value
            .Replace("\0", string.Empty, StringComparison.Ordinal)
            .Replace("\r\n", " ", StringComparison.Ordinal)
            .Replace('\r', ' ')
            .Replace('\n', ' ')
            .Replace('\t', ' ')
            .Replace(',', ';'));

    /// <summary>
    /// The longest any field may be for fields of these lengths to fit <see cref="MaximumPayloadBytes"/>
    /// together, each written as UTF-16 with its terminating null, or <see cref="int.MaxValue"/> when
    /// they fit as they are. The level is the highest that fits: fields at or under it are kept
    /// whole, and every longer field is cut to it, so the longest fields give way first and none is
    /// cut further than the budget needs. Numeric fields are counted as their text, which is within a few
    /// bytes of their binary form either way, far inside the headroom the budget leaves.
    /// </summary>
    /// <param name="lengths">The length of each field, in characters.</param>
    public static int FieldLengthLimit(IReadOnlyList<int> lengths)
    {
        int remaining = (MaximumPayloadBytes / sizeof(char)) - lengths.Count;
        int[] ascending = [.. lengths.Order()];

        for (int index = 0; index < ascending.Length; index++)
        {
            int sharing = ascending.Length - index;

            if ((long)ascending[index] * sharing > remaining)
            {
                return remaining / sharing;
            }

            remaining -= ascending[index];
        }

        return int.MaxValue;
    }

    private static string Fit(string value, int level) =>
        value.Length <= level
            ? value
            : UntrustedText.Cut(value, level - TruncationMarker.Length) + TruncationMarker;
}
