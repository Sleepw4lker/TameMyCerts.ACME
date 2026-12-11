namespace TameMyCerts.Acme.Domain.Administration;

/// <summary>
/// How an Admin Event's field values are written. The strings are a contract: the provider parses
/// counts, identifiers and sizes back into the integers the channel declares (ADR 0023), so every
/// producer writes them the same way. The formatting is <see cref="EventFieldValues"/>, which the
/// Audit Events share; the members here forward to it.
/// </summary>
public static class AdminFieldValues
{
    /// <summary>What a field carries when its value does not apply or is not known.</summary>
    public const string NotApplicable = "-";

    /// <summary>A count, identifier or size: digits in the invariant culture.</summary>
    public static string Number(long value) => EventFieldValues.Number(value);

    /// <summary>An HRESULT as eight hexadecimal digits: <c>0x80094012</c>.</summary>
    public static string HResult(int value) => EventFieldValues.HResult(value);

    /// <summary>A duration in whole seconds, the fraction dropped.</summary>
    public static string Seconds(TimeSpan duration) => EventFieldValues.Seconds(duration);
}
