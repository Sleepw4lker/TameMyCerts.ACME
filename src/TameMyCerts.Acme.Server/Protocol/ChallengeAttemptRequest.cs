using System.Text.Json;
using System.Text.Json.Serialization;
using TameMyCerts.Acme.Domain;
using TameMyCerts.Acme.Domain.Orders;
using TameMyCerts.Acme.Validation;

namespace TameMyCerts.Acme.Server.Protocol;

/// <summary>
/// The payload that asks for a Challenge to be attempted (RFC 8555 §7.5.1): <c>{}</c>. What
/// matters is that it is a JSON object rather than nothing, which is a POST-as-GET. The one
/// member read is <c>ancestorDomain</c> of a <c>dns-persist-01</c> response, which is recognised
/// and declined (draft-ietf-acme-dns-persist-03 §6.2).
/// </summary>
public sealed class ChallengeAttemptRequest
{
    /// <summary>
    /// The <c>ancestorDomain</c> member as sent: <see cref="JsonValueKind.Undefined"/> when it is
    /// absent, so that an explicit <c>null</c> is told apart from no member at all.
    /// </summary>
    [JsonPropertyName("ancestorDomain")]
    public JsonElement AncestorDomain { get; set; }

    /// <summary>
    /// Why the response is refused before anything is queued, or <see langword="null"/> when it is
    /// not. Only a <c>dns-persist-01</c> Challenge reads <c>ancestorDomain</c>; every other type
    /// ignores the member, as RFC 8555 §7.5.1 leaves a member it does not define.
    /// </summary>
    /// <param name="challenge">The Challenge the response is for.</param>
    public AcmeProblem? Refusal(Challenge challenge)
    {
        ArgumentNullException.ThrowIfNull(challenge);

        if (AncestorDomain.ValueKind is JsonValueKind.Undefined
            || !string.Equals(challenge.Type, DnsPersist01ChallengeValidator.ChallengeType, StringComparison.Ordinal))
        {
            return null;
        }

        // §4: "A CA MUST reject with an HTTP malformed error ... any POST to an accepted pending,
        // processing, or already-finalized challenge that attempts to change, add, or remove
        // ancestorDomain." No response with the member is ever accepted, so one that carries it
        // after acceptance can only be adding it.
        if (challenge.Status is not ChallengeStatus.Pending)
        {
            return AcmeProblem.Malformed(
                "This Challenge has already accepted a response without ancestorDomain, and a later response may not add one.");
        }

        if (!JsonString.TryRead(AncestorDomain, out string? ancestor))
        {
            return AcmeProblem.Malformed("The ancestorDomain member must be a JSON string.");
        }
        string name = challenge.Authorization.Identifier.WithoutWildcard.Value;

        // §6.2 item 2: "The ancestorDomain value MUST be a lowercase A-label domain name
        // ([RFC5890]) with no trailing dot and no *. wildcard prefix", within the DNS length
        // limits. Those are the name rules of a dns Identifier, and parsing gives back the same
        // spelling only for a name already in that form.
        IdentifierParseResult parsed = Identifier.Parse("dns", ancestor);

        if (!parsed.IsValid
            || parsed.Identifier.IsWildcard
            || !string.Equals(parsed.Identifier.Value, ancestor, StringComparison.Ordinal))
        {
            return AcmeProblem.Malformed(
                $"The ancestorDomain '{ProblemDetail.Echo(ancestor)}' is not a lowercase A-label domain name without a trailing dot or a wildcard prefix.");
        }

        // §6.2 item 3: "R MUST be a whole-label proper suffix of A containing strictly fewer
        // labels than A. A domain is not an ancestor of itself". A proper ancestor is shorter than
        // the name, whose own record name fits the length limits (the challenge is not offered
        // otherwise), so its record name fits them too.
        if (!name.EndsWith("." + ancestor, StringComparison.Ordinal))
        {
            return AcmeProblem.Malformed(
                $"The ancestorDomain '{ProblemDetail.Echo(ancestor)}' is not a proper ancestor of {name}: it must be that name with one or more of its leading labels removed.");
        }

        // §6.2 item 4: "If the CA declines an ancestorDomain under this item, or its policy does
        // not permit subdomain validation at the requested ancestorDomain, the CA MUST reject the
        // challenge with an unauthorized error". Validating at an ancestor is not implemented.
        return AcmeProblem.Unauthorized(
            "This ACME Server does not validate dns-persist-01 at an ancestor domain. Publish the record at " +
            $"_validation-persist.{name} and answer the Challenge with {{}}.");
    }
}
