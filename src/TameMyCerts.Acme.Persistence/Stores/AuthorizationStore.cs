using Microsoft.EntityFrameworkCore;
using TameMyCerts.Acme.Domain.Orders;

namespace TameMyCerts.Acme.Persistence.Stores;

/// <summary>Authorizations, with their Challenges.</summary>
public sealed class AuthorizationStore(AcmeDbContext database)
{
    /// <summary>
    /// The Authorizations one batch of the retention sweep deletes: each takes up to four
    /// Challenges with it, a row lock in each of their four indexes, so a batch holds up to 3,200
    /// locks on the Challenges, well below the 5,000 at which SQL Server takes a lock on the whole
    /// table (ADR 0021).
    /// </summary>
    public const int RetentionBatchSize = 200;

    /// <summary>The Authorization with this identifier, with its Challenges, if there is one.</summary>
    public Task<Authorization?> FindByIdAsync(string id, CancellationToken cancellationToken) =>
        database.Authorizations
            .Include(authorization => authorization.Challenges)
            .SingleOrDefaultAsync(authorization => authorization.Id == id, cancellationToken);

    /// <summary>
    /// The Account's Authorizations still pending: what deactivating the Account cancels, so that
    /// its Orders in flight become invalid and nothing queued for it is attempted.
    /// </summary>
    // Stryker disable once Boolean: no synchronization context here, so ConfigureAwait(true) is equivalent
    public async Task<IReadOnlyList<Authorization>> PendingForAccountAsync(
        string accountId,
        DateTime now,
        CancellationToken cancellationToken) =>
        await database.Authorizations
            .Where(authorization =>
                authorization.AccountId == accountId
                && authorization.Status == AuthorizationStatus.Pending
                && authorization.ExpiresAtUtc > now)
            .ToListAsync(cancellationToken)
            .ConfigureAwait(false);

    /// <summary>
    /// Saves, unless another writer got to the Authorization first (ADR 0005): the Validation
    /// engine settling it, or another node. On a lost race the Authorization and its Challenges
    /// are reloaded to what that writer made them and false is returned; what stands is that
    /// writer's outcome.
    /// </summary>
    public Task<bool> TrySaveAsync(CancellationToken cancellationToken) => database.TrySaveChangesAsync(cancellationToken);

    /// <summary>
    /// Saves, after a lost race has been decided again over what the other writer left. Losing a
    /// second time in a row is an exceptional condition and surfaces as one.
    /// </summary>
    public Task SaveAsync(CancellationToken cancellationToken) => database.SaveChangesAsync(cancellationToken);

    /// <summary>
    /// Deletes the Authorizations that had expired by <paramref name="now"/> and are held by no
    /// Order any more, oldest first and no more than <paramref name="limit"/>: one batch of the
    /// retention sweep (ADR 0021). Their Challenges go with them. One an Order still holds stays
    /// whatever its expiry, since the Order's state is read from it; the Order sweep frees it.
    /// Returns how many Authorizations went.
    /// </summary>
    public Task<int> DeleteExpiredUnreferencedAsync(DateTime now, int limit, CancellationToken cancellationToken) =>
        database.Authorizations
            .Where(authorization =>
                authorization.ExpiresAtUtc <= now
                && !database.Orders.Any(order => order.Authorizations.Any(held => held.Id == authorization.Id)))
            .DeleteOldestAsync(authorization => authorization.ExpiresAtUtc, limit, cancellationToken);

    /// <summary>
    /// Every valid Authorization of the Account for exactly this Identifier (a wildcard is its own
    /// Identifier) that has not expired by <paramref name="now"/>: what a third party's proof of
    /// control takes from the Account that ordered the certificate. Pending ones are not among them.
    /// </summary>
    // Stryker disable once Boolean: no synchronization context here, so ConfigureAwait(true) is equivalent
    public async Task<IReadOnlyList<Authorization>> FindValidAsync(
        string accountId,
        Identifier identifier,
        DateTime now,
        CancellationToken cancellationToken) =>
        await ValidFor(accountId, now)
            .Where(authorization =>
                authorization.IdentifierType == identifier.Type
                && authorization.IdentifierValue == identifier.Value)
            .ToListAsync(cancellationToken)
            .ConfigureAwait(false);

    /// <summary>
    /// The Account's valid Authorization for the Identifier that is good for longest, if it has
    /// one that is still valid at <paramref name="validAtLeastUntil"/> — so that a repeat Order in
    /// the same week does not repeat the work. A new Order passes a moment that leaves its client
    /// time to finalize (<see cref="Authorization.MinimumRemainingForReuse"/> from now); a caller
    /// that needs an Authorization valid at this very moment passes now.
    /// </summary>
    public Task<Authorization?> FindReusableAsync(
        string accountId,
        Identifier identifier,
        DateTime validAtLeastUntil,
        CancellationToken cancellationToken) =>
        ValidFor(accountId, validAtLeastUntil)
            .Where(authorization =>
                authorization.IdentifierType == identifier.Type
                && authorization.IdentifierValue == identifier.Value)
            .OrderByDescending(authorization => authorization.ExpiresAtUtc)
            .FirstOrDefaultAsync(cancellationToken);

    /// <summary>
    /// For each of the Identifiers of a new Order, the Authorization
    /// <see cref="FindReusableAsync(string, Identifier, DateTime, CancellationToken)"/> would find,
    /// looked up for all of them in one query: an Order may name up to
    /// <see cref="Order.MaximumIdentifiers"/>. An Identifier with none has no entry.
    /// </summary>
    /// <remarks>
    /// The query asks for the values only, which the Account and Identifier index has right after
    /// the Account, so it seeks each value and reads the status and expiry from the index itself.
    /// The type is matched here: another type with the same value is another Identifier.
    /// </remarks>
    // Stryker disable once Boolean: no synchronization context here, so ConfigureAwait(true) is equivalent
    public async Task<IReadOnlyDictionary<Identifier, Authorization>> FindReusableAsync(
        string accountId,
        IReadOnlyCollection<Identifier> identifiers,
        DateTime validAtLeastUntil,
        CancellationToken cancellationToken)
    {
        HashSet<Identifier> wanted = [.. identifiers];
        List<string> values = [.. wanted.Select(identifier => identifier.Value)];

        List<Authorization> candidates = await ValidFor(accountId, validAtLeastUntil)
            .Where(authorization => values.Contains(authorization.IdentifierValue))
            .ToListAsync(cancellationToken)
            .ConfigureAwait(false);

        return candidates
            .Where(authorization => wanted.Contains(authorization.Identifier))
            .GroupBy(authorization => authorization.Identifier)
            .ToDictionary(found => found.Key, found => found.MaxBy(authorization => authorization.ExpiresAtUtc)!);
    }

    /// <summary>
    /// The Account's valid Authorizations that have not expired by <paramref name="until"/>, for
    /// any Identifier: what the lookups of a valid Authorization narrow down.
    /// </summary>
    private IQueryable<Authorization> ValidFor(string accountId, DateTime until) =>
        database.Authorizations
            .Where(authorization =>
                authorization.AccountId == accountId
                && authorization.Status == AuthorizationStatus.Valid
                && authorization.ExpiresAtUtc > until);
}
