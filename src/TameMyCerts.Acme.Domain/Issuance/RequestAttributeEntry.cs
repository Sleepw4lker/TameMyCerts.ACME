using System.Globalization;
using System.Text;

namespace TameMyCerts.Acme.Domain.Issuance;

/// <summary>
/// One request attribute the ACME Server adds to a submission, describing the enrolling client
/// (ADR 0087). A record at the Certification Authority and never a basis for a decision: anyone
/// who can submit to the Certification Authority directly can set any request attribute, these
/// names included.
/// </summary>
/// <remarks>
/// The value is sanitised on the way in, so that no value can end its own line and begin another
/// attribute: the attribute string is <c>name:value</c> lines separated by newlines, and an
/// attribute a client could inject (<c>san:upn=…</c>, <c>ExpirationDate:…</c>) is what
/// <c>EDITF_ATTRIBUTESUBJECTALTNAME2</c> turns into a certificate. The name is never built from
/// input; it is one of <see cref="RequestAttributeNames"/>.
/// </remarks>
public sealed class RequestAttributeEntry
{
    /// <summary>The longest value sent, the truncation marker included.</summary>
    public const int MaximumValueLength = 256;

    /// <summary>What marks a value that was cut to <see cref="MaximumValueLength"/>.</summary>
    public const string TruncationMarker = "...";

    /// <summary>What stands for a value that is empty, so that a line never ends at its colon.</summary>
    public const string EmptyValue = "(none)";

    private RequestAttributeEntry(string name, string value)
    {
        Name = name;
        Value = value;
    }

    /// <summary>The attribute's name: a constant of <see cref="RequestAttributeNames"/>.</summary>
    public string Name { get; }

    /// <summary>The attribute's value, already sanitised: one line, at most <see cref="MaximumValueLength"/> characters.</summary>
    public string Value { get; }

    /// <summary>The attribute as the line the Certification Authority reads.</summary>
    public string Line => Name + ":" + Value;

    /// <summary>Makes the attribute <paramref name="name"/> with <paramref name="value"/> sanitised.</summary>
    public static RequestAttributeEntry Of(string name, string? value) => new(name, Sanitize(value));

    /// <summary>
    /// The value as one line of at most <see cref="MaximumValueLength"/> characters: every control
    /// character, which includes CR and LF, and the Unicode line and paragraph separators become a
    /// space, and a longer value is cut and ends in <see cref="TruncationMarker"/>. Nothing is
    /// interpreted, so nothing is escaped: what cannot be sent as it is, is not sent as it is.
    /// </summary>
    public static string Sanitize(string? value)
    {
        if (string.IsNullOrEmpty(value))
        {
            return EmptyValue;
        }

        // Stryker disable once Linq: the capacity is a hint; the builder grows to whatever is appended
        StringBuilder builder = new(Math.Min(value.Length, MaximumValueLength));

        foreach (char character in value)
        {
            UnicodeCategory category = char.GetUnicodeCategory(character);

            builder.Append(category is UnicodeCategory.Control or UnicodeCategory.LineSeparator or UnicodeCategory.ParagraphSeparator
                ? ' '
                : character);
        }

        if (builder.Length <= MaximumValueLength)
        {
            return builder.ToString();
        }

        int keep = MaximumValueLength - TruncationMarker.Length;

        // Never cut a surrogate pair in half.
        if (char.IsHighSurrogate(builder[keep - 1]))
        {
            keep--;
        }

        return builder.ToString(0, keep) + TruncationMarker;
    }
}
