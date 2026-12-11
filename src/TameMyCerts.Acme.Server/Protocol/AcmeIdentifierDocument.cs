using System.Text.Json.Serialization;
using TameMyCerts.Acme.Domain.Orders;

namespace TameMyCerts.Acme.Server.Protocol;

/// <summary>An identifier object (RFC 8555 §9.7.7) as a client sees it.</summary>
public sealed record AcmeIdentifierDocument
{
    /// <summary>The identifier type, such as <c>dns</c>.</summary>
    [JsonPropertyName("type")]
    [JsonPropertyOrder(1)]
    public required string Type { get; init; }

    /// <summary>The name or address itself.</summary>
    [JsonPropertyName("value")]
    [JsonPropertyOrder(2)]
    public required string Value { get; init; }

    /// <summary>The Identifier as a client is shown it.</summary>
    public static AcmeIdentifierDocument For(Identifier identifier) => new()
    {
        Type = identifier.TypeName,
        Value = identifier.Value,
    };
}
