using System.Buffers.Text;
using TameMyCerts.Acme.Domain;
using TameMyCerts.Acme.Domain.Orders;
using TameMyCerts.Acme.Validation.Ports;

namespace TameMyCerts.Acme.Validation;

/// <summary>
/// <c>dns-01</c> (RFC 8555 §8.4): reads the TXT record at <c>_acme-challenge.</c> under the
/// Identifier from the zone's authoritative name servers.
/// </summary>
/// <remarks>
/// <para>
/// ADR 0007: the record is read from the servers that hold the zone, never through a cache, so
/// that it is seen as soon as the server owner publishes it. How the servers are found, asked and
/// bounded, and how a CNAME at the challenge name is followed, is <see cref="DnsTxtLookup"/>, which
/// <c>dns-persist-01</c> shares. A match against any TXT record at the final name is sufficient,
/// not merely the first.
/// </para>
/// </remarks>
public sealed class Dns01ChallengeValidator(
    IDnsResolver resolver,
    ValidationTargetPolicy targets,
    TimeProvider clock) : IChallengeValidator
{
    /// <summary>The challenge type on the wire.</summary>
    public const string ChallengeType = "dns-01";

    private const string ChallengeLabel = "_acme-challenge.";

    private readonly DnsTxtLookup _lookup = new(resolver, targets, clock);

    /// <inheritdoc/>
    public string Type => ChallengeType;

    /// <summary>Any DNS name, a wildcard included; an IP address has no zone to publish a record in.</summary>
    public bool Supports(Identifier identifier) => identifier.Type is IdentifierType.Dns;

    /// <summary>The name the record is published under: the challenge label ahead of the Identifier, without a wildcard's leading label.</summary>
    private static string ChallengeNameFor(Identifier identifier) => ChallengeLabel + identifier.WithoutWildcard.Value;

    /// <summary>The value the record must hold: the SHA-256 digest of the key authorization, base64url (RFC 8555 §8.4).</summary>
    private static string ExpectedRecordFor(string keyAuthorization) =>
        Base64Url.EncodeToString(KeyAuthorization.Digest(keyAuthorization));

    /// <inheritdoc/>
    public Task<ChallengeValidationOutcome> ValidateAsync(
        ChallengeValidationRequest request,
        CancellationToken cancellationToken) =>
        _lookup.ValidateAsync(
            ChallengeNameFor(request.Identifier),
            new ExpectedValueJudge(ExpectedRecordFor(request.KeyAuthorization)),
            request.Attempt,
            cancellationToken);

    /// <summary>A record counts when it holds exactly the expected digest.</summary>
    private sealed class ExpectedValueJudge(string expected) : ITxtRecordJudge
    {
        public ChallengeValidationOutcome? Accepts(IReadOnlyList<string> texts) =>
            texts.Contains(expected, StringComparer.Ordinal) ? ChallengeValidationOutcome.Success : null;

        public ChallengeValidationOutcome Rejects(IReadOnlyList<string> texts, string where) =>
            ChallengeValidationOutcome.Failure(
                AcmeProblemTypes.Unauthorized,
                $"The TXT records at {where} do not include the one expected " +
                "for this Account and Challenge. Check that the record was published by the client holding this Account's key.");
    }
}
