using System.Text.Json;
using System.Text.Json.Serialization;

namespace TameMyCerts.Acme.Server.Protocol.Jws;

/// <summary>The protected header members RFC 8555 §6.2 requires, as they arrive.</summary>
public sealed class JwsProtectedHeader
{
    /// <summary>The signature algorithm.</summary>
    [JsonPropertyName("alg")]
    public string? Alg { get; set; }

    /// <summary>The nonce the request spends.</summary>
    [JsonPropertyName("nonce")]
    public string? Nonce { get; set; }

    /// <summary>The URL the request was signed for, which must be the one it was posted to.</summary>
    [JsonPropertyName("url")]
    public string? Url { get; set; }

    /// <summary>The signing key itself, when the request carries it rather than naming an Account.</summary>
    [JsonPropertyName("jwk")]
    public JsonElement? Jwk { get; set; }

    /// <summary>The URL of the Account whose key signed the request, when it names one.</summary>
    [JsonPropertyName("kid")]
    public string? Kid { get; set; }

    /// <summary>
    /// The extensions the sender requires the recipient to understand (RFC 7515 §4.1.11). Only
    /// whether it is present matters: the ACME Server implements no JWS extension.
    /// </summary>
    [JsonPropertyName("crit")]
    public JsonElement Crit { get; set; }
}
