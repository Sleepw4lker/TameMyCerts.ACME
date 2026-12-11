using System.Buffers;
using System.Buffers.Text;
using System.Diagnostics.CodeAnalysis;

namespace TameMyCerts.Acme.Domain;

/// <summary>
/// Base64url as RFC 7515 §2 writes it, which every ACME value a client encodes is (RFC 8555 §6.1):
/// the URL-safe alphabet only, with no trailing '=' and no white space or line breaks.
/// </summary>
/// <remarks>
/// The platform's base64url validator and decoder let padding and white space through, and RFC
/// 8555 §6.1 says a value with trailing '=' MUST be rejected. The alphabet is checked first, then
/// the platform's validator, which refuses a length that leaves a lone character and unused bits
/// that are not zero: every value that passes is the one spelling of its bytes.
/// </remarks>
public static class StrictBase64Url
{
    private static readonly SearchValues<char> s_alphabet =
        SearchValues.Create("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_");

    /// <summary>Whether <paramref name="text"/> is base64url as RFC 7515 §2 writes it. The empty text is: it encodes no bytes.</summary>
    public static bool IsValid(ReadOnlySpan<char> text) => !text.ContainsAnyExcept(s_alphabet) && Base64Url.IsValid(text);

    /// <summary>Decodes <paramref name="text"/>; false when it is not base64url as RFC 7515 §2 writes it.</summary>
    public static bool TryDecode(ReadOnlySpan<char> text, [NotNullWhen(true)] out byte[]? bytes)
    {
        bytes = IsValid(text) ? Base64Url.DecodeFromChars(text) : null;

        return bytes is not null;
    }
}
