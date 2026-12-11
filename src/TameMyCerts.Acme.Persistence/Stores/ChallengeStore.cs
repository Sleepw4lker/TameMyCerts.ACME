using Microsoft.EntityFrameworkCore;
using TameMyCerts.Acme.Domain.Orders;
using TameMyCerts.Acme.Persistence.Configurations;

namespace TameMyCerts.Acme.Persistence.Stores;

/// <summary>
/// Challenges, and the Validation queue they form: a processing Challenge whose next attempt is
/// due, and that no node holds a claim on, is queued (ADR 0005).
/// </summary>
public sealed class ChallengeStore(AcmeDbContext database)
{
    /// <summary>The Challenge with this identifier, with its Authorization, if there is one.</summary>
    public Task<Challenge?> FindByIdAsync(string id, CancellationToken cancellationToken) =>
        database.Challenges
            .Include(challenge => challenge.Authorization)
            .SingleOrDefaultAsync(challenge => challenge.Id == id, cancellationToken);

    /// <summary>
    /// Every Account that has a Challenge due for an attempt and not claimed, with the time its
    /// oldest such Challenge fell due, in no particular order. All of them, not the first few: which Account is served
    /// next is the Validation engine's choice (ADR 0005), and an Account left out here could never
    /// be chosen.
    /// </summary>
    public async Task<IReadOnlyList<DueAccount>> DueAccountsAsync(DateTime now, CancellationToken cancellationToken)
    {
        // Stryker disable once Boolean: no synchronization context here, so ConfigureAwait(true) is equivalent
        var accounts = await Queued(now)
            .GroupBy(challenge => challenge.Authorization.AccountId)
            .Select(group => new { AccountId = group.Key, Oldest = group.Min(challenge => challenge.NextAttemptAtUtc!.Value) })
            .ToListAsync(cancellationToken)
            .ConfigureAwait(false);

        return [.. accounts.Select(account => new DueAccount(account.AccountId, account.Oldest))];
    }

    /// <summary>
    /// The Challenges that fell due before <paramref name="cutoff"/> and are still waiting:
    /// how many, when the oldest fell due, and the Authorizations of the first
    /// <paramref name="samples"/> of them, oldest first. What a stalled Validation engine leaves
    /// behind (ADR 0005); one count and one short list, whatever the backlog.
    /// </summary>
    public async Task<OverdueChallenges> OverdueAsync(DateTime cutoff, int samples, CancellationToken cancellationToken)
    {
        IQueryable<Challenge> overdue = database.Challenges
            .Where(challenge => challenge.Status == ChallengeStatus.Processing && challenge.NextAttemptAtUtc < cutoff);

        // Stryker disable once Boolean: no synchronization context here, so ConfigureAwait(true) is equivalent
        var oldest = await overdue
            .OrderBy(challenge => challenge.NextAttemptAtUtc)
            .ThenBy(challenge => challenge.Id)
            .Take(samples)
            .Select(challenge => new { challenge.AuthorizationId, DueAt = challenge.NextAttemptAtUtc!.Value })
            .ToListAsync(cancellationToken)
            .ConfigureAwait(false);

        if (oldest.Count is 0)
        {
            return new OverdueChallenges(0, OldestDueAtUtc: null, []);
        }

        // Counted after the samples, so that a Challenge settled in between cannot leave a count with no sample.
        // Stryker disable once Boolean: no synchronization context here, so ConfigureAwait(true) is equivalent
        int count = await overdue.CountAsync(cancellationToken).ConfigureAwait(false);

        return new OverdueChallenges(Math.Max(count, oldest.Count), oldest[0].DueAt, [.. oldest.Select(challenge => challenge.AuthorizationId)]);
    }

    /// <summary>
    /// The identifier of the Account's Challenge that has been due longest and is not claimed,
    /// leaving out <paramref name="excluded"/>, or null when it has no other. Claimed with
    /// <see cref="ClaimAsync"/> and read again with <see cref="FindDueAsync"/> by the attempt that
    /// makes it, in a context of its own.
    /// </summary>
    public Task<string?> NextDueAsync(string accountId, DateTime now, IReadOnlyCollection<string> excluded, CancellationToken cancellationToken) =>
        Queued(now)
            .Where(challenge => challenge.Authorization.AccountId == accountId && !excluded.Contains(challenge.Id))
            .OrderBy(challenge => challenge.NextAttemptAtUtc)
            .ThenBy(challenge => challenge.Id)
            .Select(challenge => challenge.Id)
            .FirstOrDefaultAsync(cancellationToken);

    /// <summary>
    /// When the earliest processing Challenge that is not due yet at <paramref name="now"/> falls
    /// due, or null when none waits for a later attempt: the time the Validation engine sets itself
    /// to look at the queue again. One <c>MIN</c> over the queue's index, whatever the backlog. A
    /// Challenge due already is left out: it is the queue's, and one the engine cannot take now,
    /// claimed elsewhere or held back after a failure, must not wake it again at once.
    /// </summary>
    public Task<DateTime?> NextDueAtAsync(DateTime now, CancellationToken cancellationToken) =>
        database.Challenges
            .Where(challenge => challenge.Status == ChallengeStatus.Processing && challenge.NextAttemptAtUtc > now)
            .MinAsync(challenge => challenge.NextAttemptAtUtc, cancellationToken);

    /// <summary>
    /// Claims the Challenge for an attempt by this node until <paramref name="until"/>, in one
    /// conditional statement: true when it was still due at <paramref name="now"/> and no claim
    /// held it, false when another node holds or has settled it. Of the nodes that find a Challenge
    /// due at once, the database lets exactly one claim it (ADR 0005). A claim ends with the save of
    /// the attempt's outcome (<see cref="TrySaveAttemptAsync"/>), when this node gives it back
    /// (<see cref="ReleaseAsync"/>), or, should the node stop for good, when it expires.
    /// </summary>
    public async Task<bool> ClaimAsync(string id, DateTime now, DateTime until, CancellationToken cancellationToken) =>
        // Stryker disable once Boolean: no synchronization context here, so ConfigureAwait(true) is equivalent
        await Queued(now)
            .Where(challenge => challenge.Id == id)
            .ExecuteUpdateAsync(setters => setters.SetProperty(challenge => EF.Property<DateTime?>(challenge, ChallengeConfiguration.ClaimedUntilUtc), until), cancellationToken)
            .ConfigureAwait(false) is 1;

    /// <summary>
    /// Gives back this node's claim on the Challenge, the one that holds until
    /// <paramref name="until"/>, after an attempt that saved no outcome: the Challenge is queued
    /// again at once rather than once the claim expires. A claim another node has taken since,
    /// this one having expired, is left alone.
    /// </summary>
    public Task ReleaseAsync(string id, DateTime until, CancellationToken cancellationToken) =>
        database.Challenges
            .Where(challenge => challenge.Id == id && EF.Property<DateTime?>(challenge, ChallengeConfiguration.ClaimedUntilUtc) == until)
            .ExecuteUpdateAsync(setters => setters.SetProperty(challenge => EF.Property<DateTime?>(challenge, ChallengeConfiguration.ClaimedUntilUtc), (DateTime?)null), cancellationToken);

    /// <summary>
    /// The Challenge with this identifier if it is still due for an attempt, with everything
    /// Validation needs: the Authorization whose outcome it decides and the Account whose key
    /// thumbprint it proves. Null when another node settled it since it was queued.
    /// </summary>
    public Task<Challenge?> FindDueAsync(string id, DateTime now, CancellationToken cancellationToken) =>
        database.Challenges
            .Where(challenge => challenge.Id == id && challenge.Status == ChallengeStatus.Processing && challenge.NextAttemptAtUtc <= now)
            .Include(challenge => challenge.Authorization)
            .ThenInclude(authorization => authorization.Account)
            .SingleOrDefaultAsync(cancellationToken);

    /// <summary>
    /// The type of the Challenge that proved each of these Authorizations, by Authorization
    /// identifier: the valid one, which is the only one that matters once the Authorization is
    /// valid, however long ago and for whichever Order it was completed. An Authorization with no
    /// valid Challenge has no entry.
    /// </summary>
    public async Task<IReadOnlyDictionary<string, string>> ValidatedTypesAsync(
        IReadOnlyCollection<string> authorizationIds,
        CancellationToken cancellationToken)
    {
        // Stryker disable once Boolean: no synchronization context here, so ConfigureAwait(true) is equivalent
        var valid = await database.Challenges
            .Where(challenge => authorizationIds.Contains(challenge.AuthorizationId) && challenge.Status == ChallengeStatus.Valid)
            .OrderBy(challenge => challenge.Id)
            .Select(challenge => new { challenge.AuthorizationId, challenge.Type })
            .ToListAsync(cancellationToken)
            .ConfigureAwait(false);

        // Stryker disable once Linq: a group is never empty, so First and FirstOrDefault agree
        return valid
            .GroupBy(challenge => challenge.AuthorizationId)
            .ToDictionary(group => group.Key, group => group.First().Type);
    }

    /// <summary>
    /// Saves, unless another node got to one of the rows first (ADR 0005: the deployment is a
    /// single node, but built so a farm is a configuration change). On a lost race every pending
    /// change is dropped and its row reloaded to what that node made it — not only the row that
    /// conflicted, because the outcome of an attempt is written to the Challenge and its
    /// Authorization together, and half an outcome must not survive to the next save. False is
    /// returned.
    /// </summary>
    public Task<bool> TrySaveAsync(CancellationToken cancellationToken) => database.TrySaveChangesAsync(cancellationToken);

    /// <summary>
    /// Saves the outcome of an attempt on <paramref name="challenge"/>, read with
    /// <see cref="FindDueAsync"/> after its claim, and ends the claim in the same save, so that a
    /// retry due sooner than the claim would expire is attempted when it falls due. As
    /// <see cref="TrySaveAsync"/> otherwise: false on a lost race, and nothing of this outcome saved.
    /// </summary>
    public Task<bool> TrySaveAttemptAsync(Challenge challenge, CancellationToken cancellationToken)
    {
        database.Entry(challenge).Property<DateTime?>(ChallengeConfiguration.ClaimedUntilUtc).CurrentValue = null;

        return database.TrySaveChangesAsync(cancellationToken);
    }

    /// <summary>The Challenges the Validation queue holds at <paramref name="now"/>: processing, due, and not claimed.</summary>
    private IQueryable<Challenge> Queued(DateTime now) =>
        database.Challenges.Where(challenge => challenge.Status == ChallengeStatus.Processing
            && challenge.NextAttemptAtUtc <= now
            && (EF.Property<DateTime?>(challenge, ChallengeConfiguration.ClaimedUntilUtc) == null
                || EF.Property<DateTime?>(challenge, ChallengeConfiguration.ClaimedUntilUtc) <= now));
}
