using TameMyCerts.Acme.Domain.Orders;

namespace TameMyCerts.Acme.Validation;

/// <summary>
/// What one Validation attempt is about.
/// </summary>
/// <param name="Identifier">The name control of which is being demonstrated.</param>
/// <param name="Token">The Challenge's token.</param>
/// <param name="KeyAuthorization">The value the client must have published: the token bound to its Account key (RFC 8555 §8.1).</param>
/// <param name="AccountId">The Account the Challenge belongs to, for the challenge types that bind a proof to the Account itself rather than to its key.</param>
/// <param name="Attempt">
/// Which attempt at the Challenge this is, counted from zero: the number of attempts that failed
/// before it. The DNS challenges ask a different sixteen of a zone's name server addresses on each
/// attempt (ADR 0007).
/// </param>
public sealed record ChallengeValidationRequest(
    Identifier Identifier,
    string Token,
    string KeyAuthorization,
    string AccountId = "",
    int Attempt = 0);
