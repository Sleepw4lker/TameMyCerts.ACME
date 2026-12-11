using System.Globalization;

namespace TameMyCerts.Acme.Domain;

/// <summary>
/// How a field value of an Audit Event or an Admin Event is written. The strings are a contract:
/// the provider parses counts, identifiers, sizes and times back into the types each channel
/// declares (ADR 0023), so both channels and every producer write them the same way, in the
/// invariant culture. The ACME wire has its own timestamp format, which this does not serve.
/// </summary>
public static class EventFieldValues
{
    /// <summary>A count, identifier or size: digits in the invariant culture.</summary>
    public static string Number(long value) => value.ToString(CultureInfo.InvariantCulture);

    /// <summary>An HRESULT as eight hexadecimal digits: <c>0x80094012</c>.</summary>
    public static string HResult(int value) => string.Create(CultureInfo.InvariantCulture, $"0x{value:X8}");

    /// <summary>A share of a limit, in percent, to one decimal place.</summary>
    public static string Percentage(double value) => value.ToString("F1", CultureInfo.InvariantCulture);

    /// <summary>A duration in whole seconds, the fraction dropped.</summary>
    public static string Seconds(TimeSpan duration) => Number((long)duration.TotalSeconds);

    /// <summary>ISO 8601 in UTC, to the second, which is how every timestamp in both channels reads.</summary>
    public static string Timestamp(DateTime utc) =>
        DateTime.SpecifyKind(utc, DateTimeKind.Utc).ToString("yyyy-MM-dd'T'HH:mm:ss'Z'", CultureInfo.InvariantCulture);
}
