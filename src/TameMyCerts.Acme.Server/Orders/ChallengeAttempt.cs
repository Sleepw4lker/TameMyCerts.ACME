using TameMyCerts.Acme.Domain;
using TameMyCerts.Acme.Domain.Accounts;
using TameMyCerts.Acme.Domain.Orders;
using TameMyCerts.Acme.Persistence.Stores;
using TameMyCerts.Acme.Server.Protocol;
using TameMyCerts.Acme.Server.RateLimiting;
using TameMyCerts.Acme.Validation;

namespace TameMyCerts.Acme.Server.Orders;

/// <summary>
/// Queues a Challenge for the Validation engine when its Account says it has published its
/// response (RFC 8555 §7.5.1). Validation is never performed inline (ADR 0005): that would block
/// the request for seconds and rule out the retries the RFC recommends. The Validation engine is
/// woken instead, so the first attempt starts as soon as one of its workers is free. A Challenge
/// that is no longer pending is left as it is, so that a client which retries the POST after a
/// timeout sees the same thing it would have seen.
/// </summary>
/// <remarks>
/// The Challenge attempt limit is asked only where a probe is actually about to be queued (ADR
/// 0049): after the request's own refusals and the Authorization's status, and never for a
/// Challenge already processing, so a client polling hard is never throttled.
/// </remarks>
public sealed class ChallengeAttempt(
    ChallengeStore challenges,
    ChallengeAttemptRateLimiter attempts,
    ValidationWake wake)
{
    /// <summary>Queues the Challenge for its first attempt, if it is pending, or refuses the request.</summary>
    /// <param name="challenge">The Challenge, as loaded for the Account that owns it.</param>
    /// <param name="request">The challenge payload, as read.</param>
    /// <param name="account">The Account that asked, whose Challenge attempt window is spent.</param>
    /// <param name="now">The moment the request is judged at, which its answer reports the Challenge at too.</param>
    /// <param name="cancellationToken">Cancels the save.</param>
    public async Task<ChallengeAttemptResult> AttemptAsync(
        Challenge challenge,
        ChallengeAttemptRequest request,
        Account account,
        DateTime now,
        CancellationToken cancellationToken)
    {
        // Refused before the Challenge is touched: draft-ietf-acme-dns-persist-03 §6.2 has
        // these rejections "leave the challenge's existing state unchanged".
        if (request.Refusal(challenge) is { } refusal)
        {
            return ChallengeAttemptResult.Refused(refusal);
        }

        if (challenge.Status is ChallengeStatus.Pending)
        {
            AuthorizationStatus authorizationStatus = challenge.Authorization.StatusAt(now);

            if (authorizationStatus is not AuthorizationStatus.Pending)
            {
                return ChallengeAttemptResult.Refused(AcmeProblem.Malformed(
                    $"The Authorization is {authorizationStatus.ToWireName()}; only a Challenge of a " +
                    "pending Authorization can be attempted. Place a new Order."));
            }

            // Only here, where a probe is actually about to be queued (ADR 0049). A
            // POST-as-GET, and a re-POST to a Challenge already processing, both fall past
            // this branch and cost nothing, so a client polling hard is never throttled.
            if (await attempts.RefusalAsync(account.Id, cancellationToken) is { } rateLimited)
            {
                return ChallengeAttemptResult.Refused(rateLimited);
            }

            challenge.Begin(now);

            // Two POSTs racing for one pending Challenge: the loser's Challenge is reloaded to
            // what the winner made it, which is the same processing Challenge either way.
            await challenges.TrySaveAsync(cancellationToken);

            // The first attempt is due now; this node's Validation engine looks at its queue
            // at once rather than at its next tick, and starts the attempt on the next free
            // worker. The request still validates nothing (ADR 0005).
            wake.Wake();
        }

        return ChallengeAttemptResult.Answered;
    }
}
