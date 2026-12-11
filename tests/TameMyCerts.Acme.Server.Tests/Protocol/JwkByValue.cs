using System.Buffers.Text;
using System.Text.Json;

namespace TameMyCerts.Acme.Server.Tests.Protocol;

/// <summary>
/// Whether a JWK a request carries names a key the test knows, judged by the key's value rather
/// than by its spelling, and without the ACME Server's own key parser (#1192). The ACME Server
/// takes a coordinate, modulus or exponent with leading zero octets as the same key, with the same
/// RFC 7638 thumbprint, on purpose; a judge that compares the base64url text calls that the wrong
/// key.
/// </summary>
internal static class JwkByValue
{
    /// <summary>The members compared as text; every other member the key carries is an unsigned integer.</summary>
    private static readonly string[] s_textMembers = ["kty", "crv"];

    /// <summary>
    /// Whether <paramref name="jwk"/> is an object whose members, read by their lexically last
    /// values (RFC 8259 §4), are those of <paramref name="key"/>: <c>kty</c> and <c>crv</c> as the
    /// same strings, and every other member the key carries (<c>x</c> and <c>y</c>, or <c>n</c> and
    /// <c>e</c>) as base64url that RFC 7515 §2 allows, of the same unsigned big-endian integer once
    /// leading zero octets are dropped. Members the key does not carry are ignored.
    /// </summary>
    public static bool NamesTheKey(JsonElement jwk, string key)
    {
        if (jwk.ValueKind is not JsonValueKind.Object)
        {
            return false;
        }

        Dictionary<string, JsonElement> sent = new(StringComparer.Ordinal);

        foreach (JsonProperty member in jwk.EnumerateObject())
        {
            sent[member.Name] = member.Value;
        }

        using var document = JsonDocument.Parse(key);

        return document.RootElement.EnumerateObject().All(member =>
            sent.TryGetValue(member.Name, out JsonElement value)
            && TextOf(value) is { } text
            && (s_textMembers.Contains(member.Name)
                ? text == member.Value.GetString()
                : Magnitude(text) is { } magnitude && magnitude.SequenceEqual(Magnitude(member.Value.GetString()!)!)));
    }

    /// <summary>The member's text, or null when it is no string, or a string no .NET string can hold.</summary>
    private static string? TextOf(JsonElement value)
    {
        if (value.ValueKind is not JsonValueKind.String)
        {
            return null;
        }

        try
        {
            return value.GetString();
        }
        catch (InvalidOperationException)
        {
            return null;
        }
    }

    /// <summary>
    /// The unsigned integer the base64url text encodes, without leading zero octets, or null when
    /// the text is no base64url as RFC 7515 §2 writes it: the URL-safe alphabet only, no padding,
    /// no white space, and no bits set past the last octet.
    /// </summary>
    private static byte[]? Magnitude(string text)
    {
        if (text.Length % 4 is 1 || !text.All(character => char.IsAsciiLetterOrDigit(character) || character is '-' or '_'))
        {
            return null;
        }

        byte[] bytes = Base64Url.DecodeFromChars(text);

        return Base64Url.EncodeToString(bytes) == text ? [.. bytes.SkipWhile(octet => octet is 0)] : null;
    }
}
