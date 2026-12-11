using System.Text.Json.Serialization;

namespace TameMyCerts.Acme.Server.Protocol;

/// <summary>The payload of a registration (RFC 8555 §7.3). Every member is optional.</summary>
/// <remarks>
/// <c>externalAccountBinding</c> is not read: External Account Binding is out of scope, and a
/// client that sends one anyway is registered like any other. Neither is <c>contact</c>: the ACME
/// Server stores no contact addresses, so whatever the client sends under it is an unknown member
/// and ignored, as RFC 8555 has a server ignore them, whatever its JSON type.
/// </remarks>
public sealed class NewAccountRequest
{
    /// <summary>Whether the client agreed to the terms of service, which the Account records.</summary>
    [JsonPropertyName("termsOfServiceAgreed")]
    public bool? TermsOfServiceAgreed { get; set; }

    /// <summary>Whether the client wants an existing Account found by its key, and nothing registered.</summary>
    [JsonPropertyName("onlyReturnExisting")]
    public bool? OnlyReturnExisting { get; set; }
}
