namespace TameMyCerts.Acme.Validation;

/// <summary>
/// A challenge type this build implements, registered beside its validator. The validators
/// themselves are scoped and need the ports they validate through, so the set of their names is
/// recorded separately for the places that only need the names: the settings check at startup and
/// the Challenge Offer, which reads the deployment's narrowing against it (ADR 0053).
/// </summary>
/// <param name="Name">The challenge type on the wire, for example <c>dns-01</c>.</param>
public sealed record ImplementedChallengeType(string Name);
