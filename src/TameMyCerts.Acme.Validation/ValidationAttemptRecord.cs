namespace TameMyCerts.Acme.Validation;

/// <summary>One Validation attempt as the egress aggregator counts it (<see cref="ValidationEgressMonitor"/>).</summary>
/// <param name="ChallengeId">The Challenge attempted.</param>
/// <param name="ChallengeType">Its type on the wire, for example <c>http-01</c>.</param>
/// <param name="AccountId">The Account whose Challenge was attempted.</param>
/// <param name="AuthorizationId">The Authorization the Challenge belongs to, which an Admin Event names as a sample.</param>
/// <param name="Identifier">The Identifier's value: the host a Connection Target was named by.</param>
/// <param name="Outcome">How the attempt ended.</param>
/// <param name="CorrelationId">The attempt's correlation identifier.</param>
public sealed record ValidationAttemptRecord(
    string ChallengeId,
    string ChallengeType,
    string AccountId,
    string AuthorizationId,
    string Identifier,
    ChallengeValidationOutcome Outcome,
    string CorrelationId);
