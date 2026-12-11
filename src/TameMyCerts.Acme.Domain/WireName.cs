namespace TameMyCerts.Acme.Domain;

/// <summary>
/// The wire value of a state or type: the member's name in lowercase, which is how every
/// RFC 8555 status and identifier type is spelled.
/// </summary>
public static class WireName
{
    /// <summary>The value as RFC 8555 spells it on the wire, for example <c>pending</c>.</summary>
    public static string ToWireName<TEnum>(this TEnum value)
        where TEnum : struct, Enum
        => value.ToString().ToLowerInvariant();
}
