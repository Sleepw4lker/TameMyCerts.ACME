using System.Text.Encodings.Web;
using System.Text.Json;
using System.Text.Json.Serialization;

namespace TameMyCerts.Acme.Server.Protocol;

/// <summary>
/// How the ACME Server serialises every response body.
/// </summary>
/// <remarks>
/// JSON is emitted compact and on a single line. This is a client accommodation, not a preference:
/// acme.sh extracts the authorizations array with a line-oriented regular expression, and pretty
/// printing breaks it. Nothing here should be "tidied up".
/// </remarks>
public static class AcmeJson
{
    /// <summary>The serializer options every body is written with: compact, nulls omitted, URLs unescaped.</summary>
    public static readonly JsonSerializerOptions Options = new()
    {
        WriteIndented = false,
        DefaultIgnoreCondition = JsonIgnoreCondition.WhenWritingNull,

        // URLs and Identifiers go into these bodies verbatim. The default encoder would escape
        // characters that are perfectly legal in a JSON string, which clients that pattern-match
        // the raw body would then fail to recognise. Nothing here is ever embedded in HTML.
        Encoder = JavaScriptEncoder.UnsafeRelaxedJsonEscaping,
    };

    /// <summary>Serializes a body with <see cref="Options"/>.</summary>
    public static string Serialize<TValue>(TValue value) => JsonSerializer.Serialize(value, Options);
}
