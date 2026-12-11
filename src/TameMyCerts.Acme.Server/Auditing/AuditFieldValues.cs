using System.Globalization;

namespace TameMyCerts.Acme.Server.Auditing;

/// <summary>
/// Turns the string a domain <see cref="Domain.Auditing.AuditField"/> carries into the value the
/// provider's parameter is typed as, so that the channel declares counts, identifiers and sizes
/// as integers and the percentage as a double (ADR 0023), and a collector compares them as such.
/// </summary>
/// <remarks>
/// The strings are the domain's own, written in the invariant culture by
/// <see cref="Domain.Auditing.AuditEvents"/>; one that does not parse is a programming error,
/// refused loudly, which the guard turns into a loss record rather than a lost event.
/// </remarks>
public static class AuditFieldValues
{
    private static readonly Dictionary<Type, Func<string, object>> s_parsers = new()
    {
        [typeof(string)] = value => value,
        [typeof(int)] = value => int.Parse(value, NumberStyles.Integer, CultureInfo.InvariantCulture),
        [typeof(long)] = value => long.Parse(value, NumberStyles.Integer, CultureInfo.InvariantCulture),
        [typeof(double)] = value => double.Parse(value, NumberStyles.Float, CultureInfo.InvariantCulture),
    };

    /// <summary>The parameter types the provider may declare.</summary>
    public static IReadOnlyCollection<Type> SupportedTypes => s_parsers.Keys;

    /// <summary>The value as the provider's parameter of that type takes it.</summary>
    public static object Parse(Type type, string value) => s_parsers[type](value);
}
