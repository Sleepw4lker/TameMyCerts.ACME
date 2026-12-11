using System.Text.Json.Serialization;
using TameMyCerts.Acme.Domain;
using TameMyCerts.Acme.Domain.Orders;
using TameMyCerts.Acme.Validation;

namespace TameMyCerts.Acme.Server.Protocol;

/// <summary>
/// The authorization object of RFC 8555 §7.1.4, as a client sees it.
/// </summary>
/// <remarks>
/// <para>
/// The status is the Authorization's, never a Challenge's: a Challenge is never reported valid
/// while its Authorization is still pending, because at least one client searches the whole
/// authorization body for a valid status and would stop early.
/// </para>
/// <para>
/// A wildcard's Authorization names the base name and says it is for a wildcard, as §7.1.4
/// requires; the Order keeps the wildcard. Clients derive the challenge record's name from the
/// Authorization's Identifier, so the leading label must not be there.
/// </para>
/// </remarks>
public sealed record AcmeAuthorizationDocument
{
    /// <summary>The Identifier the Authorization is for, without the wildcard label.</summary>
    [JsonPropertyName("identifier")]
    [JsonPropertyOrder(1)]
    public required AcmeIdentifierDocument Identifier { get; init; }

    /// <summary>The Authorization's status as of now.</summary>
    [JsonPropertyName("status")]
    [JsonPropertyOrder(2)]
    public required string Status { get; init; }

    /// <summary>When the Authorization expires.</summary>
    [JsonPropertyName("expires")]
    [JsonPropertyOrder(3)]
    public required string Expires { get; init; }

    /// <summary>
    /// The Challenges offered while the Authorization is pending, deactivated or expired; the one
    /// attempted once it is valid or invalid (RFC 8555 §7.1.4). Ordered by type so that every
    /// response lists them alike.
    /// </summary>
    [JsonPropertyName("challenges")]
    [JsonPropertyOrder(4)]
    public required IReadOnlyList<AcmeChallengeDocument> Challenges { get; init; }

    /// <summary>Present, and true, only for a wildcard: the member is absent otherwise, as Boulder emits it.</summary>
    [JsonPropertyName("wildcard")]
    [JsonPropertyOrder(5)]
    public bool? Wildcard { get; init; }

    /// <summary>The Authorization as a client is shown it at <paramref name="now"/>.</summary>
    public static AcmeAuthorizationDocument For(Authorization authorization, DateTime now, AcmeUrls urls, DnsPersistIssuers issuers)
    {
        AuthorizationStatus status = authorization.StatusAt(now);

        // RFC 8555 §7.1.4: once final, the Challenge that was attempted, as Boulder lists it. The
        // others were never attempted; each stays readable at its own URL. A deactivated or
        // expired Authorization may have no attempted Challenge, so it keeps the whole offer.
        IEnumerable<Challenge> shown = status is AuthorizationStatus.Valid or AuthorizationStatus.Invalid
            ? authorization.Challenges.Where(challenge => challenge.Status is ChallengeStatus.Valid or ChallengeStatus.Invalid)
            : authorization.Challenges;

        return new()
        {
            Identifier = AcmeIdentifierDocument.For(authorization.Identifier.WithoutWildcard),
            Status = status.ToWireName(),
            Expires = AcmeTimestamp.Format(authorization.ExpiresAtUtc),
            Challenges =
            [
                .. shown
                    .OrderBy(challenge => challenge.Type, StringComparer.Ordinal)
                    .Select(challenge => AcmeChallengeDocument.For(challenge, urls, issuers)),
            ],
            Wildcard = authorization.Identifier.IsWildcard ? true : null,
        };
    }
}
