using System.Diagnostics.CodeAnalysis;
using System.Text.Json.Serialization;
using TameMyCerts.Acme.Domain;

namespace TameMyCerts.Acme.Server.Protocol;

/// <summary>
/// The payload of a POST to an Authorization's URL (RFC 8555 §7.5 and §7.5.2). Empty for a
/// POST-as-GET; a status of <c>deactivated</c> to give the Authorization up.
/// </summary>
public sealed class AuthorizationUpdateRequest
{
    /// <summary>
    /// The status asked for: <c>deactivated</c> to give the Authorization up, or null for a
    /// POST-as-GET.
    /// </summary>
    [JsonPropertyName("status")]
    public string? Status { get; set; }

    /// <summary>
    /// Reads <see cref="Status"/> into whether to deactivate the Authorization, or the problem that
    /// refuses the status asked for. An absent status asks for nothing.
    /// </summary>
    public bool TryReadDeactivation(out bool deactivate, [NotNullWhen(false)] out AcmeProblem? problem)
    {
        deactivate = string.Equals(Status, StatusMember.Deactivated, StringComparison.Ordinal);

        if (Status is null || deactivate)
        {
            problem = null;

            return true;
        }

        problem = AcmeProblem.Malformed(
            $"The only status a client may set on an Authorization is '{StatusMember.Deactivated}', not '{ProblemDetail.Echo(Status)}'.");

        return false;
    }
}
