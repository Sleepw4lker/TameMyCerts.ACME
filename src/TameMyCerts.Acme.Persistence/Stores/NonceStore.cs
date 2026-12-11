using Microsoft.EntityFrameworkCore;
using TameMyCerts.Acme.Domain;
using TameMyCerts.Acme.Domain.Nonces;

namespace TameMyCerts.Acme.Persistence.Stores;

/// <summary>
/// Issues nonces and consumes them exactly once.
/// </summary>
/// <remarks>
/// <para>
/// Consuming is a single conditional delete rather than a read followed by a delete, so two
/// requests presenting the same nonce at the same moment cannot both succeed: the database lets
/// exactly one of the deletes find a row. Expired nonces are refused the same way and left for
/// the retention sweep.
/// </para>
/// <para>
/// A nonce is an <see cref="OpaqueIdentifier"/>: lowercase hex rather than base64url, which is
/// within the alphabet RFC 8555 requires and has one case.
/// </para>
/// </remarks>
public sealed class NonceStore(AcmeDbContext database, TimeProvider clock)
{
    /// <summary>
    /// The nonces one batch of the retention sweep deletes: two row locks each, one in the table
    /// and one in the index of its value, and on a large table a page lock in that index for
    /// almost every one, since values are random. Well below the 5,000 locks on one index at which
    /// SQL Server takes a lock on the whole table instead (ADR 0021).
    /// </summary>
    public const int RetentionBatchSize = 2000;

    /// <summary>Issues a fresh nonce, saved with its expiry, and returns its value.</summary>
    public async Task<string> IssueAsync(CancellationToken cancellationToken)
    {
        string value = OpaqueIdentifier.New();

        database.Nonces.Add(new Nonce
        {
            Value = value,
            ExpiresAtUtc = clock.GetUtcNow().UtcDateTime + Nonce.Lifetime,
        });
        // Stryker disable once Boolean: no synchronization context here, so ConfigureAwait(true) is equivalent
        await database.SaveChangesAsync(cancellationToken).ConfigureAwait(false);

        return value;
    }

    /// <summary>Uses the nonce up. False if it was never issued, has been used already, or has expired.</summary>
    public async Task<bool> ConsumeAsync(string value, CancellationToken cancellationToken)
    {
        DateTime now = clock.GetUtcNow().UtcDateTime;

        // Stryker disable once Boolean: no synchronization context here, so ConfigureAwait(true) is equivalent
        int consumed = await database.Nonces
            .Where(nonce => nonce.Value == value && nonce.ExpiresAtUtc > now)
            .ExecuteDeleteAsync(cancellationToken)
            .ConfigureAwait(false);

        return consumed is 1;
    }

    /// <summary>
    /// Deletes the nonces that had expired by <paramref name="now"/>, oldest first and no more
    /// than <paramref name="limit"/>: one batch of the retention sweep (ADR 0021). Returns how
    /// many went. The table is clustered on expiry, so the batch is a seek to the last nonce it
    /// takes and a delete of the range before it (<see cref="RetentionBatch"/>).
    /// </summary>
    public Task<int> DeleteExpiredAsync(DateTime now, int limit, CancellationToken cancellationToken) =>
        database.Nonces
            .Where(nonce => nonce.ExpiresAtUtc <= now)
            .DeleteOldestAsync(nonce => nonce.ExpiresAtUtc, limit, cancellationToken);
}
