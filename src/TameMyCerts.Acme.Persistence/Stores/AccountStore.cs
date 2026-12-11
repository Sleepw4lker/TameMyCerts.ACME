using Microsoft.EntityFrameworkCore;
using TameMyCerts.Acme.Domain;
using TameMyCerts.Acme.Domain.Accounts;

namespace TameMyCerts.Acme.Persistence.Stores;

/// <summary>
/// Accounts, looked up by the thumbprint that keys them or by the identifier in their URL.
/// </summary>
/// <remarks>
/// The identifier is an <see cref="OpaqueIdentifier"/>. The thumbprint is base64url because RFC
/// 7638 says so, and is stored as the 32 bytes it encodes, so the unique index compares keys, never
/// the letter case of their encoding.
/// </remarks>
public sealed class AccountStore(AcmeDbContext database, TimeProvider clock)
{
    /// <summary>The Account registered with the key of this JWK thumbprint (RFC 7638), if there is one.</summary>
    public Task<Account?> FindByThumbprintAsync(string thumbprint, CancellationToken cancellationToken) =>
        database.Accounts.SingleOrDefaultAsync(account => account.Thumbprint == thumbprint, cancellationToken);

    /// <summary>The Account with this identifier, if there is one.</summary>
    public Task<Account?> FindByIdAsync(string id, CancellationToken cancellationToken) =>
        database.Accounts.SingleOrDefaultAsync(account => account.Id == id, cancellationToken);

    /// <summary>
    /// Registers a key. If another request registered the same key first, that Account is
    /// returned instead, marked as not created here: the unique index on the thumbprint decides
    /// the race, a client that retried a registration must land on the same Account either way,
    /// and only the request that created it reports a creation.
    /// </summary>
    public async Task<AccountCreation> CreateAsync(
        AccountKey key,
        bool termsOfServiceAgreed,
        CancellationToken cancellationToken)
    {
        DateTime now = clock.GetUtcNow().UtcDateTime;
        Account account = new()
        {
            Id = OpaqueIdentifier.New(),
            Thumbprint = key.Thumbprint,
            PublicKey = key.CanonicalJwk,
            TermsOfServiceAgreed = termsOfServiceAgreed,
            CreatedAtUtc = now,
            LastSeenAtUtc = now,
        };

        AccountKeyHistoryEntry firstKey = HistoryEntry(account.Id, key.Thumbprint, now);

        database.Accounts.Add(account);
        database.AccountKeyHistory.Add(firstKey);

        try
        {
            // Stryker disable once Boolean: no synchronization context here, so ConfigureAwait(true) is equivalent
            await database.SaveChangesAsync(cancellationToken).ConfigureAwait(false);

            return new AccountCreation(account, Created: true);
        }
        catch (DbUpdateException)
        {
            database.Entry(account).State = EntityState.Detached;
            database.Entry(firstKey).State = EntityState.Detached;

            // Stryker disable once Boolean: no synchronization context here, so ConfigureAwait(true) is equivalent
            Account? winner = await FindByThumbprintAsync(key.Thumbprint, cancellationToken).ConfigureAwait(false);

            // Only a lost race is expected here; anything else is the database's problem to report.
            if (winner is null)
            {
                throw;
            }

            return new AccountCreation(winner, Created: false);
        }
    }

    /// <summary>
    /// Notes that the Account's key signed a request that verified, if the stored last-seen time
    /// is more than <see cref="Account.SeenGranularity"/> old, and writes it. The write touches
    /// that column only and leaves the concurrency token alone, so it never fails a change another
    /// request is making to the Account, nor is failed by one.
    /// </summary>
    public async Task RecordSeenAsync(Account account, CancellationToken cancellationToken)
    {
        DateTime now = clock.GetUtcNow().UtcDateTime;

        if (!account.MarkSeen(now))
        {
            return;
        }

        // The row was just read, so the guard only matters to a concurrent writer that got there
        // first with a later time, which it keeps.
        // Stryker disable once Boolean,Equality: no synchronization context here, so ConfigureAwait(true) is equivalent; and a row already seen at this very time is given the same time again, which changes nothing
        await database.Accounts
            .Where(stored => stored.Id == account.Id && stored.LastSeenAtUtc < now)
            .ExecuteUpdateAsync(setters => setters.SetProperty(stored => stored.LastSeenAtUtc, now), cancellationToken)
            .ConfigureAwait(false);

        // Already written: a later save of this Account for another reason must not write it again.
        database.MarkSaved(account, tracked => tracked.LastSeenAtUtc, now);
    }

    /// <summary>
    /// Deletes Dormant Accounts (ADR 0021): the ones that hold no Issuance Record and no Order and
    /// whose key last signed a request more than <paramref name="dormancyPeriod"/> ago, oldest
    /// first and no more than <paramref name="limit"/>. Their Authorizations go with them. Returns
    /// the Accounts that went, so that each can be audited.
    /// </summary>
    /// <remarks>
    /// The candidates are read, then each is deleted by its own statement with the rule applied
    /// again, and reported only when that statement removed it. An Account that signed a request
    /// or placed an Order in between is not deleted, and one another node's sweep deleted first is
    /// not deleted a second time: neither is reported, so each deletion is audited once, by the
    /// node that made it. One statement per Account also keeps each delete, with the
    /// Authorizations and the key history it cascades to, a short transaction of its own.
    /// </remarks>
    public async Task<IReadOnlyList<DeletedDormantAccount>> DeleteDormantAsync(
        TimeSpan dormancyPeriod,
        int limit,
        CancellationToken cancellationToken)
    {
        DateTime dormantBefore = Account.DormantBefore(clock.GetUtcNow().UtcDateTime, dormancyPeriod);

        // Stryker disable once Boolean: no synchronization context here, so ConfigureAwait(true) is equivalent
        List<DeletedDormantAccount> candidates = await Dormant(dormantBefore)
            .OrderBy(account => account.LastSeenAtUtc)
            .Take(limit)
            .Select(account => new DeletedDormantAccount(
                account.Id,
                account.Thumbprint,
                account.CreatedAtUtc,
                account.LastSeenAtUtc))
            .ToListAsync(cancellationToken)
            .ConfigureAwait(false);

        List<DeletedDormantAccount> deleted = [];

        foreach (DeletedDormantAccount candidate in candidates)
        {
            // Stryker disable once Boolean: no synchronization context here, so ConfigureAwait(true) is equivalent
            int removed = await Dormant(dormantBefore)
                .Where(account => account.Id == candidate.Id)
                .ExecuteDeleteAsync(cancellationToken)
                .ConfigureAwait(false);

            if (removed is 1)
            {
                deleted.Add(candidate);
            }
        }

        return deleted;
    }

    /// <summary>The rule of <see cref="Account.IsDormant"/> as a query: the Accounts last seen before the cutoff that hold neither an Issuance Record nor an Order.</summary>
    private IQueryable<Account> Dormant(DateTime dormantBefore) =>
        database.Accounts.Where(account =>
            account.LastSeenAtUtc < dormantBefore
            && !database.IssuanceRecords.Any(record => record.AccountId == account.Id)
            && !database.Orders.Any(order => order.AccountId == account.Id));

    /// <summary>Saves the changes made to loaded Accounts.</summary>
    public Task SaveAsync(CancellationToken cancellationToken) => database.SaveChangesAsync(cancellationToken);

    /// <summary>
    /// Saves the Account and whatever was staged with it, unless another writer got to one of the
    /// rows first (ADR 0005): the Validation engine settling an Authorization that was being
    /// cancelled, or another node. On a lost race every loaded row is reloaded to what that
    /// writer made it and false is returned, so that the caller can decide again over what stands.
    /// </summary>
    public Task<bool> TrySaveAsync(CancellationToken cancellationToken) => database.TrySaveChangesAsync(cancellationToken);

    /// <summary>
    /// Replaces the key the Account is, keeping its identifier and everything else, and saves —
    /// unless the row has moved on: another request registered the new key as an Account of its
    /// own in the meantime, which the unique index on the thumbprint refuses, or changed this
    /// Account, which the concurrency token refuses. On a lost race the Account is reloaded to
    /// what that request made it and false is returned; the caller looks again and answers from
    /// what it finds. A refusal that is not a lost race — nothing holds the new key, and the row
    /// is as it was — is the database's problem to report, and is rethrown as with
    /// <see cref="CreateAsync"/>.
    /// </summary>
    public async Task<bool> TryChangeKeyAsync(Account account, AccountKey newKey, CancellationToken cancellationToken)
    {
        account.ChangeKey(newKey.Thumbprint, newKey.CanonicalJwk);

        // Saved with the change itself, so that the history has the key if and only if the Account does.
        AccountKeyHistoryEntry entry = HistoryEntry(account.Id, newKey.Thumbprint, clock.GetUtcNow().UtcDateTime);
        database.AccountKeyHistory.Add(entry);

        try
        {
            // Stryker disable once Boolean: no synchronization context here, so ConfigureAwait(true) is equivalent
            await database.SaveChangesAsync(cancellationToken).ConfigureAwait(false);

            return true;
        }
        catch (DbUpdateConcurrencyException)
        {
            database.Entry(entry).State = EntityState.Detached;
            // Stryker disable once Boolean: no synchronization context here, so ConfigureAwait(true) is equivalent
            await database.Entry(account).ReloadAsync(cancellationToken).ConfigureAwait(false);

            return false;
        }
        catch (DbUpdateException)
        {
            database.Entry(entry).State = EntityState.Detached;
            // Stryker disable once Boolean: no synchronization context here, so ConfigureAwait(true) is equivalent
            await database.Entry(account).ReloadAsync(cancellationToken).ConfigureAwait(false);
            // Stryker disable once Boolean: no synchronization context here, so ConfigureAwait(true) is equivalent
            Account? holder = await FindByThumbprintAsync(newKey.Thumbprint, cancellationToken).ConfigureAwait(false);

            if (holder is null)
            {
                throw;
            }

            return false;
        }
    }

    private static AccountKeyHistoryEntry HistoryEntry(string accountId, string thumbprint, DateTime effectiveAtUtc) => new()
    {
        AccountId = accountId,
        Thumbprint = thumbprint,
        EffectiveAtUtc = effectiveAtUtc,
    };
}
