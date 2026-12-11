using TameMyCerts.Acme.Domain;
using TameMyCerts.Acme.Domain.Orders;
using TameMyCerts.Acme.Persistence.Stores;
using TameMyCerts.Acme.Server.Protocol;
using TameMyCerts.Acme.Server.RateLimiting;

namespace TameMyCerts.Acme.Server.Orders;

/// <summary>
/// Gives an Authorization up at its Account's request (RFC 8555 §7.5.2), if it is still pending or
/// valid.
/// </summary>
/// <remarks>
/// The Validation engine may settle the same Authorization at the same moment: a deactivation
/// that loses that race is applied again over what the engine left, and refused only if nothing
/// is left to give up, so that success always means the Authorization is gone. Giving up one
/// whose Validation has already failed an attempt counts as a failed Validation (ADR 0049).
/// </remarks>
public sealed class AuthorizationDeactivation(
    AuthorizationStore authorizations,
    FailedValidationRateLimiter failedValidations)
{
    /// <summary>Deactivates the Authorization and saves it, or refuses when it can no longer be given up.</summary>
    /// <param name="authorization">The Authorization, as loaded for the Account that owns it.</param>
    /// <param name="now">The moment the request is judged at, which its answer reports the Authorization at too.</param>
    /// <param name="cancellationToken">Cancels the save.</param>
    public async Task<AuthorizationDeactivationResult> DeactivateAsync(
        Authorization authorization,
        DateTime now,
        CancellationToken cancellationToken)
    {
        if (!authorization.CanBeDeactivatedAt(now))
        {
            return CannotBeDeactivated(authorization, now);
        }

        bool failing = IsFailing(authorization, now);
        authorization.Deactivate();

        if (!await authorizations.TrySaveAsync(cancellationToken)
            && authorization.Status != AuthorizationStatus.Deactivated)
        {
            // The Validation engine settled it first and it was reloaded to that. The client
            // still gives it up, if there is anything left to give up.
            if (!authorization.CanBeDeactivatedAt(now))
            {
                return CannotBeDeactivated(authorization, now);
            }

            failing = IsFailing(authorization, now);
            authorization.Deactivate();
            await authorizations.SaveAsync(cancellationToken);
        }

        // Counted as a failed Validation, or a client could start Validation, let an attempt
        // fail and give the Authorization up before the last one, probing a host without ever
        // being counted. One never attempted is a client cleaning up, and costs nothing.
        if (failing)
        {
            failedValidations.Count(authorization.AccountId, authorization.Identifier);
        }

        return AuthorizationDeactivationResult.Deactivated;
    }

    /// <summary>
    /// Whether giving the Authorization up now counts as a failed Validation (ADR 0049): it is
    /// pending and one of its Challenges has already failed an attempt.
    /// </summary>
    private static bool IsFailing(Authorization authorization, DateTime now) =>
        authorization.StatusAt(now) is AuthorizationStatus.Pending
        && authorization.Challenges.Any(challenge => challenge.FailedAttempts > 0);

    private static AuthorizationDeactivationResult CannotBeDeactivated(Authorization authorization, DateTime now) =>
        AuthorizationDeactivationResult.Refused(AcmeProblem.Malformed(
            $"The Authorization is {authorization.StatusAt(now).ToWireName()}; only a pending or valid " +
            "Authorization can be deactivated."));
}
