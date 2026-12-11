using TameMyCerts.Acme.Domain.Orders;

namespace TameMyCerts.Acme.Validation;

/// <summary>
/// The Challenge Offer: which Challenges an Authorization offers for an Identifier. The validators
/// in the build (ADR 0008), narrowed to the types the deployment offers (ADR 0053), narrowed to
/// those that can prove control of the Identifier's kind.
/// </summary>
/// <remarks>
/// An Identifier for which the offer is empty cannot be validated by this ACME Server and is
/// refused when the Order is placed, rather than accepted into an Authorization nothing can
/// complete. The offer is decided when the Authorization is created: a Challenge already offered
/// is still performed by its validator after the deployment stops offering its type, which is why
/// <see cref="ValidatorFor"/> does not ask the deployment again.
/// </remarks>
public sealed class ChallengeOffering(IEnumerable<IChallengeValidator> validators, OfferedChallengeTypes offered)
{
    /// <summary>The challenge types offered for the Identifier, in a stable order.</summary>
    public IReadOnlyList<string> TypesFor(Identifier identifier) =>
    [
        .. validators
            .Where(validator => offered.Offers(validator.Type) && validator.Supports(identifier))
            .Select(validator => validator.Type)
            .Order(StringComparer.Ordinal),
    ];

    /// <summary>The validator that performs Challenges of this type.</summary>
    /// <param name="type">A challenge type this offering produced, for example <c>http-01</c>.</param>
    /// <exception cref="InvalidOperationException">No validator, or more than one, is registered for the type.</exception>
    public IChallengeValidator ValidatorFor(string type) =>
        validators.Single(validator => string.Equals(validator.Type, type, StringComparison.Ordinal));
}
