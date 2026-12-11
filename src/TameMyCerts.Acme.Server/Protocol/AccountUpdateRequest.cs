using System.Text.Json;
using System.Text.Json.Serialization;
using TameMyCerts.Acme.Domain;

namespace TameMyCerts.Acme.Server.Protocol;

/// <summary>
/// The payload of a POST to an Account's URL (RFC 8555 §7.3.2 and §7.3.6). Empty for a
/// POST-as-GET; a status of <c>deactivated</c> to walk away. Any other status is ignored, and so is
/// every other member, <c>contact</c> included: the ACME Server stores no contact addresses.
/// </summary>
public sealed class AccountUpdateRequest
{
    /// <summary>
    /// The <c>status</c> as the client sent it, whatever JSON type it is, or null when absent. Only
    /// the string <c>deactivated</c> means anything (see <see cref="AsksForDeactivation"/>).
    /// </summary>
    [JsonPropertyName("status")]
    public JsonElement? Status { get; set; }

    /// <summary>
    /// Whether the request asks to deactivate the Account (RFC 8555 §7.3.6). RFC 8555 §7.3.2 makes
    /// the server ignore every other <c>status</c>, so none is refused: certbot updates an Account by
    /// posting the account object it was handed back, and that object carries the status this ACME
    /// Server put there. A value that is not even a string is ignored
    /// the same way rather than failing the whole request, and so is a string that cannot be read,
    /// such as one holding an unpaired surrogate escape.
    /// </summary>
    public bool AsksForDeactivation =>
        Status is { } status
        && JsonString.TryRead(status, out string? value)
        && string.Equals(value, StatusMember.Deactivated, StringComparison.Ordinal);
}
