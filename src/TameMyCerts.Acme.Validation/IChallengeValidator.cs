using TameMyCerts.Acme.Domain.Orders;

namespace TameMyCerts.Acme.Validation;

/// <summary>
/// One way of demonstrating control of an Identifier. New Challenge types are added by
/// implementing this and registering it in dependency injection — at compile time, never as a
/// plugin, because this process holds Enroll on Certificate Templates and, where revocation is
/// switched on, Certification Authority officer rights (ADR 0004, ADR 0008).
/// </summary>
public interface IChallengeValidator
{
    /// <summary>The challenge type on the wire, for example <c>http-01</c>.</summary>
    string Type { get; }

    /// <summary>Whether this Challenge can prove control of the Identifier at all: a wildcard cannot be fetched over HTTP.</summary>
    bool Supports(Identifier identifier);

    /// <summary>Performs one attempt. Transport failures are outcomes, not exceptions.</summary>
    Task<ChallengeValidationOutcome> ValidateAsync(ChallengeValidationRequest request, CancellationToken cancellationToken);
}
