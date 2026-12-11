using System.Text.Json;
using System.Text.Json.Serialization;

namespace TameMyCerts.Acme.Server.Protocol.Jws;

/// <summary>
/// The flattened JWS JSON serialisation RFC 8555 §6.2 requires, as it arrives. Members are
/// nullable so that a missing one is refused with a problem document rather than a parse error.
/// </summary>
public sealed class JwsEnvelope
{
    /// <summary>The protected header, base64url-encoded JSON.</summary>
    [JsonPropertyName("protected")]
    public string? Protected { get; set; }

    /// <summary>The payload, base64url-encoded; empty for a POST-as-GET.</summary>
    [JsonPropertyName("payload")]
    public string? Payload { get; set; }

    /// <summary>The signature over the protected header and the payload, base64url-encoded.</summary>
    [JsonPropertyName("signature")]
    public string? Signature { get; set; }

    /// <summary>An unprotected header, which RFC 8555 forbids. Present means refused.</summary>
    [JsonPropertyName("header")]
    public JsonElement? Header { get; set; }
}
