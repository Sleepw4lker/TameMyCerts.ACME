using System.Diagnostics.CodeAnalysis;
using System.Text.Json;

namespace TameMyCerts.Acme.Domain;

/// <summary>
/// Reads a JSON member that a client sent and that is kept as a <see cref="JsonElement"/>, whatever
/// its type, as a string. Every such read goes through here, so that no request member can be
/// a string the ACME Server fails to read.
/// </summary>
/// <remarks>
/// The JSON parser checks neither a string's UTF-8 nor its escaped surrogate pairs: <c>"\uD800"</c>
/// parses. Reading the string checks both, and <see cref="JsonElement.GetString"/> throws for
/// either. A string that cannot be read is no value at all, so it reads as "not a string", which
/// each caller already treats as it treats a member of the wrong type.
/// </remarks>
public static class JsonString
{
    /// <summary>
    /// Reads <paramref name="element"/> as a string; false when it is not a JSON string or holds
    /// one that cannot be read.
    /// </summary>
    public static bool TryRead(JsonElement element, [NotNullWhen(true)] out string? value)
    {
        value = null;

        if (element.ValueKind is not JsonValueKind.String)
        {
            return false;
        }

        try
        {
            value = element.GetString()!;
        }
        catch (InvalidOperationException)
        {
            return false;
        }

        return true;
    }
}
