using Microsoft.Extensions.Options;
using TameMyCerts.Acme.Domain.Accounts;
using TameMyCerts.Acme.Domain.Auditing;
using TameMyCerts.Acme.Domain.BackgroundWork;
using TameMyCerts.Acme.Domain.Issuance;
using TameMyCerts.Acme.Domain.Orders;
using TameMyCerts.Acme.Domain.Ports;
using TameMyCerts.Acme.Persistence.Stores;

namespace TameMyCerts.Acme.Server.Retention;

/// <summary>
/// Deletes what has outlived its purpose (ADR 0021): nonces past their hour; Orders a reuse
/// window past their expiry, which is the latest they reach a terminal state, and invalid Orders
/// a day after they went invalid; Authorizations
/// past their expiry that no Order holds any more, with their Challenges; Issuance Records a
/// grace period past their certificate's expiry; Dormant Accounts, which hold none of those and whose key
/// has signed nothing for the configured dormancy period (<see cref="RetentionOptions.AccountDormancy"/>).
/// </summary>
/// <remarks>
/// <para>
/// This runs in the hosted service because SQL Server Express has no SQL Server Agent to
/// schedule it with, and a PKI administrator must never have to run maintenance by hand. Every
/// delete is one batch, oldest first, and its own transaction, so no long transaction is ever
/// held on an edition limited in cores and buffer pool. Each store sizes its batch so that the
/// row locks it takes, one per row in every index of the table and of the tables the delete
/// cascades to, stay well below the 5,000 at which SQL Server escalates to a lock on the whole
/// table, which would hold every ACME request writing to it until the batch commits.
/// </para>
/// <para>
/// Each table is drained: batch after batch until one comes back short or
/// <see cref="DrainBudget"/> of the cycle has passed, and every table gets its first batch
/// whatever the budget. Nonces are the one table no budget bounds as a whole: every newNonce
/// response and every POST response issues one (ADR 0065), and the nonce limit is per address,
/// so a few dozen addresses, or one host routed many IPv6 /64s, each within its own limit,
/// issue more than any fixed batch per cycle deletes. The other tables grow no faster than the
/// per-address budgets allow (ADR 0049), but their batches are small, so a backlog after an
/// outage is drained the same way. The budget keeps a long drain from delaying the rest of the
/// cycle indefinitely; what it leaves is taken up at the next. Dormant Accounts are one batch
/// per cycle: each is deleted by a statement of its own.
/// </para>
/// <para>
/// In a farm the sweep runs on one node at a time (<see cref="IFarmExclusiveWorkUnit"/>): nodes
/// deleting from the same tables at once block on each other's locks, and deadlock when their scan
/// and delete orders interleave.
/// </para>
/// </remarks>
public sealed partial class RetentionSweepWorkUnit(
    NonceStore nonces,
    OrderStore orders,
    AuthorizationStore authorizations,
    IssuanceRecordStore records,
    AccountStore accounts,
    IOptionsMonitor<RetentionOptions> options,
    IAuditSink audit,
    CorrelationContext correlation,
    TimeProvider clock,
    ILogger<RetentionSweepWorkUnit> logger) : IFarmExclusiveWorkUnit
{
    /// <summary>
    /// How long a cycle goes on deleting further batches while each comes back full, measured
    /// with the injected clock from the start of the cycle and shared by every table. A
    /// constant, not a setting.
    /// </summary>
    public static readonly TimeSpan DrainBudget = TimeSpan.FromSeconds(10);

    /// <summary>A thousand candidates per cycle, each deleted by a statement of its own.</summary>
    public const int MaximumDormantAccountsPerCycle = 1000;

    /// <inheritdoc/>
    public string Name => "Retention";

    /// <inheritdoc/>
    public async Task<BackgroundWorkUnitRun> RunAsync(CancellationToken cancellationToken)
    {
        DateTime now = clock.GetUtcNow().UtcDateTime;
        long started = clock.GetTimestamp();

        // Stryker disable once Boolean: no synchronization context here, so ConfigureAwait(true) is equivalent
        int noncesDeleted = await DrainAsync(
            limit => nonces.DeleteExpiredAsync(now, limit, cancellationToken), NonceStore.RetentionBatchSize, started)
            .ConfigureAwait(false);
        // Stryker disable once Boolean: no synchronization context here, so ConfigureAwait(true) is equivalent
        int ordersDeleted = await DrainAsync(
            limit => orders.DeleteExpiredBeforeAsync(now - Order.RetentionAfterExpiry, limit, cancellationToken), OrderStore.RetentionBatchSize, started)
            .ConfigureAwait(false);
        // Stryker disable once Boolean: no synchronization context here, so ConfigureAwait(true) is equivalent
        ordersDeleted += await DrainAsync(
            limit => orders.DeleteInvalidBeforeAsync(now - Order.RetentionAfterInvalid, limit, cancellationToken), OrderStore.RetentionBatchSize, started)
            .ConfigureAwait(false);
        // Stryker disable once Boolean: no synchronization context here, so ConfigureAwait(true) is equivalent
        int authorizationsDeleted = await DrainAsync(
            limit => authorizations.DeleteExpiredUnreferencedAsync(now, limit, cancellationToken), AuthorizationStore.RetentionBatchSize, started)
            .ConfigureAwait(false);
        // Stryker disable once Boolean: no synchronization context here, so ConfigureAwait(true) is equivalent
        int recordsDeleted = await DrainAsync(
            limit => records.DeleteExpiredBeforeAsync(now - IssuanceRecord.RetentionAfterExpiry, limit, cancellationToken), IssuanceRecordStore.RetentionBatchSize, started)
            .ConfigureAwait(false);

        // After the Issuance Records, so that an Account whose last record went this cycle is judged
        // against what stands; an Order or a record keeps its Account, whatever the dormancy period.
        // Stryker disable once Boolean: no synchronization context here, so ConfigureAwait(true) is equivalent
        IReadOnlyList<DeletedDormantAccount> dormant = await accounts
            .DeleteDormantAsync(options.CurrentValue.AccountDormancy, MaximumDormantAccountsPerCycle, cancellationToken)
            .ConfigureAwait(false);

        foreach (DeletedDormantAccount account in dormant)
        {
            audit.Write(AuditEvents.DormantAccountDeletedEvent(
                AuditEnvelope.ForAccount(correlation.Current, account.Thumbprint, account.Id),
                account.CreatedAtUtc,
                account.LastSeenAtUtc));
        }

        if (noncesDeleted + ordersDeleted + authorizationsDeleted + recordsDeleted + dormant.Count > 0)
        {
            Log.Swept(logger, noncesDeleted, ordersDeleted, authorizationsDeleted, recordsDeleted, dormant.Count);
        }

        return BackgroundWorkUnitRun.Ran;
    }

    /// <summary>
    /// Deletes batch after batch until one comes back short or the cycle's budget has passed, and
    /// returns how many rows went. Each batch deletes in a statement of its own, and so in its own short
    /// transaction.
    /// </summary>
    private async Task<int> DrainAsync(Func<int, Task<int>> deleteBatch, int batchSize, long started)
    {
        int deleted = 0;
        int batch;
        do
        {
            // Stryker disable once Boolean: no synchronization context here, so ConfigureAwait(true) is equivalent
            batch = await deleteBatch(batchSize).ConfigureAwait(false);
            deleted += batch;
        }
        while (batch >= batchSize && clock.GetElapsedTime(started) < DrainBudget);

        return deleted;
    }

    private static partial class Log
    {
        [LoggerMessage(
            Level = LogLevel.Debug,
            Message = "Retention swept {Nonces} nonces, {Orders} Orders, {Authorizations} Authorizations, {IssuanceRecords} " +
                "Issuance Records and {DormantAccounts} Dormant Accounts that had outlived their purpose.")]
        public static partial void Swept(ILogger logger, int nonces, int orders, int authorizations, int issuanceRecords, int dormantAccounts);
    }
}
