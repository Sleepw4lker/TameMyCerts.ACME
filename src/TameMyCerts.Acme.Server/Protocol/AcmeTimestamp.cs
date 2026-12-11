using System.Globalization;

namespace TameMyCerts.Acme.Server.Protocol;

/// <summary>Timestamps on the wire are RFC 3339 in UTC, to the second, with the <c>Z</c> designator every client parses.</summary>
public static class AcmeTimestamp
{
    /// <summary>Formats a UTC time the way the wire carries it.</summary>
    public static string Format(DateTime utc) => utc.ToString("yyyy-MM-dd'T'HH:mm:ss'Z'", CultureInfo.InvariantCulture);
}
