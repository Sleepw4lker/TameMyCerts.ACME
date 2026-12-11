using System.Text.Json;
using System.Text.Json.Serialization;

namespace TameMyCerts.Acme.Server.Protocol;

/// <summary>
/// The keyChange object (RFC 8555 §7.3.5): the payload of the inner JWS, naming the Account
/// whose key is to change and the key it has now.
/// </summary>
public sealed class KeyChangeRequest
{
    /// <summary>The URL of the Account whose key is to change.</summary>
    [JsonPropertyName("account")]
    public string? Account { get; set; }

    /// <summary>The key the Account has now, as a JWK.</summary>
    [JsonPropertyName("oldKey")]
    public JsonElement? OldKey { get; set; }
}
