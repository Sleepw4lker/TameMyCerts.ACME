using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Storage;
using Microsoft.Extensions.Logging;
using TameMyCerts.Acme.Domain.Accounts;
using TameMyCerts.Acme.Domain.Issuance;
using TameMyCerts.Acme.Domain.Orders;

namespace TameMyCerts.Acme.Persistence.Stores;

/// <summary>Orders, with the Authorizations that decide their state.</summary>
/// <param name="database">The request's context, which reads and writes.</param>
/// <param name="options">
/// What the stores of an issuance's Issuance Record and Chain Certificates are opened with, for the
/// contexts of their own they write and ask through.
/// </param>
public sealed partial class OrderStore(AcmeDbContext database, DbContextOptions<AcmeDbContext> options)
{
    /// <summary>
    /// The Orders one batch of the retention sweep deletes: a row lock in each of the table's
    /// eight indexes, and those of the links to their Authorizations that go with them, well
    /// below the 5,000 locks at which SQL Server takes a lock on the whole table (ADR 0021).
    /// </summary>
    public const int RetentionBatchSize = 500;

    /// <summary>The Order with this identifier, with its Authorizations, if there is one.</summary>
    public Task<Order?> FindByIdAsync(string id, CancellationToken cancellationToken) =>
        database.Orders
            .Include(order => order.Authorizations)
            .SingleOrDefaultAsync(order => order.Id == id, cancellationToken);

    /// <summary>
    /// One page of the Account's Orders that can still be listed, oldest first (by creation, then
    /// identifier), with the Authorizations that decide their state (ADR 0021, ADR 0089). The
    /// database drops what is certainly not listed: an Order stored as invalid, and a pending one
    /// past its expiry, which <see cref="Order.StatusAt"/> reads as invalid. Every other stored
    /// state stays, an expired valid Order included, since its certificate can still be fetched.
    /// What remains can still be invalid at <paramref name="now"/> through an Authorization, so
    /// the caller asks <see cref="Order.StatusAt"/> of each; a page may therefore list fewer
    /// Orders than it holds, and <see cref="OrdersPage.Next"/> says where the next one starts
    /// either way.
    /// </summary>
    /// <param name="accountId">The Account whose Orders are listed.</param>
    /// <param name="now">The moment the list is asked for.</param>
    /// <param name="after">The position the previous page ended at, or null for the first page.</param>
    /// <param name="pageSize">The most Orders one page holds.</param>
    /// <param name="cancellationToken">Cancels the database work.</param>
    public async Task<OrdersPage> PageForAccountAsync(
        string accountId,
        DateTime now,
        OrdersPosition? after,
        int pageSize,
        CancellationToken cancellationToken)
    {
        IQueryable<Order> candidates = database.Orders
            .Where(order => order.AccountId == accountId
                && order.Status != OrderStatus.Invalid
                && (order.Status != OrderStatus.Pending || order.ExpiresAtUtc > now));

        if (after is { } position)
        {
            candidates = candidates.Where(order => order.CreatedAtUtc > position.CreatedAtUtc
                || (order.CreatedAtUtc == position.CreatedAtUtc && order.Id.CompareTo(position.Id) > 0));
        }

        // Stryker disable once Boolean: no synchronization context here, so ConfigureAwait(true) is equivalent
        List<Order> rows = await candidates
            .OrderBy(order => order.CreatedAtUtc)
            .ThenBy(order => order.Id)
            .Take(pageSize + 1)
            .Include(order => order.Authorizations)
            .ToListAsync(cancellationToken)
            .ConfigureAwait(false);

        if (rows.Count <= pageSize)
        {
            return new OrdersPage(rows, null);
        }

        rows.RemoveAt(pageSize);
        Order last = rows[^1];

        return new OrdersPage(rows, new OrdersPosition(last.CreatedAtUtc, last.Id));
    }

    /// <summary>
    /// Whether an Order that is not invalid at <paramref name="now"/> holds a Replacement Claim on
    /// this Predecessor Certificate (RFC 9773 §5). The database answers it alone, with the test
    /// <see cref="Order.StatusAt"/> applies written out in the query: an Order stored as invalid
    /// does not hold a claim, and nor does a pending one past its expiry or holding an
    /// Authorization that is no longer pending or valid. So the Orders that released a claim,
    /// however many an Account has left behind, are neither loaded nor their Authorizations read.
    /// </summary>
    /// <param name="replaces">The certificate identifier of the Predecessor Certificate, as the Orders hold it.</param>
    /// <param name="now">The moment the question is asked.</param>
    /// <param name="cancellationToken">Cancels the database work.</param>
    public Task<bool> IsClaimedAsync(string replaces, DateTime now, CancellationToken cancellationToken) =>
        database.Orders.AnyAsync(
            order => order.Replaces == replaces
                && order.Status != OrderStatus.Invalid
                && (order.Status != OrderStatus.Pending
                    || (order.ExpiresAtUtc > now
                        && order.Authorizations.All(authorization =>
                            (authorization.Status == AuthorizationStatus.Pending || authorization.Status == AuthorizationStatus.Valid)
                            && authorization.ExpiresAtUtc > now))),
            cancellationToken);

    /// <summary>
    /// The Account's newest Order that a newOrder for the same request can be answered with instead
    /// of placing another: not yet submitted, not expired, and still pending or ready at
    /// <paramref name="now"/>, for exactly the same Identifier set, Certificate Template (or none)
    /// and <c>replaces</c> value (or none) (ADR 0077). Null when there is none. The state is
    /// derived at read time, so the stored status only narrows the rows and
    /// <see cref="Order.StatusAt"/> decides: an Order whose Authorization has failed or expired is
    /// invalid, and is not handed back.
    /// </summary>
    /// <param name="accountId">The Account asking; another Account's Order is never reused.</param>
    /// <param name="identifierSetHash">The hash of the requested Identifier set (<see cref="Identifier.SetHash"/>).</param>
    /// <param name="certificateTemplateOid">The OID of the Certificate Template the request names as its Profile, or null.</param>
    /// <param name="replaces">The <c>replaces</c> value of the request, or null.</param>
    /// <param name="now">The moment the question is asked.</param>
    /// <param name="cancellationToken">Cancels the database work.</param>
    public async Task<Order?> FindReusableAsync(
        string accountId,
        string identifierSetHash,
        string? certificateTemplateOid,
        string? replaces,
        DateTime now,
        CancellationToken cancellationToken)
    {
        // Stryker disable once Boolean,Equality: no synchronization context here, so ConfigureAwait(true) is equivalent; and an Order that expires at this very moment reads invalid through StatusAt below, which drops it either way
        List<Order> candidates = await database.Orders
            .Include(order => order.Authorizations)
            .Where(order => order.AccountId == accountId
                && order.IdentifierSetHash == identifierSetHash
                && order.Status == OrderStatus.Pending
                && order.ExpiresAtUtc > now
                && order.CertificateTemplateOid == certificateTemplateOid
                && order.Replaces == replaces)
            .OrderByDescending(order => order.CreatedAtUtc)
            .ThenBy(order => order.Id)
            .ToListAsync(cancellationToken)
            .ConfigureAwait(false);

        return candidates.FirstOrDefault(order => order.StatusAt(now) is OrderStatus.Pending or OrderStatus.Ready);
    }

    /// <summary>
    /// The pending Orders that hold this Authorization, with the Authorizations their state is
    /// decided by: the Orders an Authorization turning valid may have made ready. The state is
    /// derived at read time, so the question whether one is ready now is for
    /// <see cref="Order.StatusAt"/>.
    /// </summary>
    // Stryker disable once Boolean: no synchronization context here, so ConfigureAwait(true) is equivalent
    public async Task<IReadOnlyList<Order>> PendingHoldingAsync(string authorizationId, CancellationToken cancellationToken) =>
        await database.Orders
            .Include(order => order.Authorizations)
            .Where(order => order.Status == OrderStatus.Pending && order.Authorizations.Any(authorization => authorization.Id == authorizationId))
            .ToListAsync(cancellationToken)
            .ConfigureAwait(false);

    /// <summary>
    /// Persists a new Order together with any new Authorizations it holds. Reused Authorizations
    /// were loaded through this same context and are linked, not recreated.
    /// </summary>
    public async Task AddAsync(Order order, CancellationToken cancellationToken)
    {
        database.Orders.Add(order);
        // Stryker disable once Boolean: no synchronization context here, so ConfigureAwait(true) is equivalent
        await database.SaveChangesAsync(cancellationToken).ConfigureAwait(false);
    }

    /// <summary>
    /// Persists a new Order that has earned the Renewal Exemption, and records on the Predecessor
    /// Certificate's Issuance Record that the exemption is granted, both in one transaction; or,
    /// when the record shows it granted already, writes nothing and returns false. The record is
    /// marked conditionally on the row rather than on what was read, as a revocation is, so that
    /// of two Orders racing for one certificate's exemption exactly one is granted it: the
    /// conditional update holds the row until the transaction ends, and the other finds it
    /// marked. The loser's Order is not staged, and is placed as any other Order is.
    /// </summary>
    /// <param name="order">The new Order, with its Authorizations.</param>
    /// <param name="predecessor">The Predecessor Certificate's Issuance Record, loaded through this store's context.</param>
    /// <param name="now">The moment the Order is placed, which the record keeps as when the exemption was granted.</param>
    /// <param name="cancellationToken">Cancels the database work.</param>
    public async Task<bool> TryAddWithRenewalExemptionAsync(
        Order order,
        IssuanceRecord predecessor,
        DateTime now,
        CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(predecessor);

        // Stryker disable once Boolean: no synchronization context here, so ConfigureAwait(true) is equivalent
        await using IDbContextTransaction transaction = await database.Database
            .BeginTransactionAsync(cancellationToken)
            .ConfigureAwait(false);

        // Stryker disable once Boolean: no synchronization context here, so ConfigureAwait(true) is equivalent
        int granted = await database.IssuanceRecords
            .Where(stored => stored.Id == predecessor.Id && stored.RenewalExemptionGrantedAtUtc == null)
            .ExecuteUpdateAsync(
                setters => setters.SetProperty(stored => stored.RenewalExemptionGrantedAtUtc, now),
                cancellationToken)
            .ConfigureAwait(false);

        if (granted is 0)
        {
            return false;
        }

        database.Orders.Add(order);
        // Stryker disable once Boolean: no synchronization context here, so ConfigureAwait(true) is equivalent
        await database.SaveChangesAsync(cancellationToken).ConfigureAwait(false);
        // Stryker disable once Boolean: no synchronization context here, so ConfigureAwait(true) is equivalent
        await transaction.CommitAsync(cancellationToken).ConfigureAwait(false);

        // Already written: a later save of this record for another reason must not write it again.
        // Stryker disable once Statement: on the tracked record, IsModified = false below puts the original value, now, back as the current one
        predecessor.GrantRenewalExemption(now);
        database.MarkSaved(predecessor, tracked => tracked.RenewalExemptionGrantedAtUtc, now);

        return true;
    }

    /// <summary>
    /// The processing Orders whose submission began before <paramref name="submittedBefore"/>,
    /// oldest first: the ones whose submission the ACME Server has lost track of.
    /// </summary>
    // Stryker disable once Boolean: no synchronization context here, so ConfigureAwait(true) is equivalent
    public async Task<IReadOnlyList<Order>> SubmittedBeforeAsync(DateTime submittedBefore, int limit, CancellationToken cancellationToken) =>
        await database.Orders
            .Include(order => order.Authorizations)
            .ThenInclude(authorization => authorization.Account)
            .Where(order => order.Status == OrderStatus.Processing && order.SubmittedAtUtc <= submittedBefore)
            .OrderBy(order => order.SubmittedAtUtc)
            .Take(limit)
            .ToListAsync(cancellationToken)
            .ConfigureAwait(false);

    /// <summary>
    /// Deletes the Orders that expired at or before <paramref name="expiredBefore"/>, oldest
    /// first and no more than <paramref name="limit"/>: one batch of the retention sweep (ADR
    /// 0021). An Order's links to its Authorizations go with it; the Authorizations stay, since
    /// a valid one may be held by a later Order too. Returns how many Orders went.
    /// </summary>
    public Task<int> DeleteExpiredBeforeAsync(DateTime expiredBefore, int limit, CancellationToken cancellationToken) =>
        database.Orders
            .Where(order => order.ExpiresAtUtc <= expiredBefore)
            .DeleteOldestAsync(order => order.ExpiresAtUtc, limit, cancellationToken);

    /// <summary>
    /// Deletes the Orders that went invalid at or before <paramref name="invalidBefore"/>, no
    /// more than <paramref name="limit"/> in all: one batch of the retention sweep (ADR 0021). Two
    /// kinds qualify. One is an Order finalization failed, which stored the time. The other is a
    /// pending Order that holds an Authorization expired at or before that moment, which is no
    /// later than the moment the Order went invalid whatever the Authorization's status: a pending
    /// Authorization that failed did so before its two hours were over, and one that was
    /// deactivated or has simply run out is invalid from its expiry at the latest. The Order may
    /// have been invalid longer than that, never shorter, so it is never deleted early. An
    /// Order's links to its Authorizations go with it. The pending ones go oldest first, the order
    /// the table is clustered in (ADR 0021). Returns how many Orders went.
    /// </summary>
    public async Task<int> DeleteInvalidBeforeAsync(DateTime invalidBefore, int limit, CancellationToken cancellationToken)
    {
        // Stryker disable once Boolean: no synchronization context here, so ConfigureAwait(true) is equivalent
        int deleted = await database.Orders
            .Where(order => order.Status == OrderStatus.Invalid && order.FailedAtUtc <= invalidBefore)
            .DeleteOldestAsync(order => order.FailedAtUtc, limit, cancellationToken)
            .ConfigureAwait(false);

        if (deleted >= limit)
        {
            return deleted;
        }

        // Stryker disable once Boolean: no synchronization context here, so ConfigureAwait(true) is equivalent
        return deleted + await database.Orders
            .Where(order => order.Status == OrderStatus.Pending
                && order.Authorizations.Any(authorization => authorization.ExpiresAtUtc <= invalidBefore))
            .DeleteOldestAsync(order => order.CreatedAtUtc, limit - deleted, cancellationToken)
            .ConfigureAwait(false);
    }

    /// <summary>Saves the Order and whatever was staged with it.</summary>
    public Task SaveAsync(CancellationToken cancellationToken) => database.SaveChangesAsync(cancellationToken);

    /// <summary>
    /// Saves, unless another writer got to the Order first (ADR 0005). On a lost race every
    /// pending change is dropped — rows staged for insertion are forgotten, and the Order is
    /// reloaded to what that writer made it — and false is returned: two finalizations racing
    /// for one Order must submit once, and an outcome recorded against an Order another node has
    /// already settled must not be written over it.
    /// </summary>
    public Task<bool> TrySaveAsync(CancellationToken cancellationToken) => database.TrySaveChangesAsync(cancellationToken);

    /// <summary>
    /// Saves the intent to submit the Order, unless another writer got first to the Order, to one
    /// of its Authorizations or to the Account (RFC 8555 §7.4: an Order is finalized only while
    /// every Authorization and the Account are valid). The Authorizations and the Account are
    /// checked, not written: two Orders holding one Authorization are finalized side by side. On
    /// a lost race every row read is reloaded to what that writer made it, as
    /// <see cref="TrySaveAsync"/> does, and false is returned.
    /// </summary>
    /// <remarks>
    /// The Order is written first, in a statement of its own, and the Account and the
    /// Authorizations are checked after it, in the same transaction (#1478). A request that reads
    /// an Order with its Authorizations takes the Order's row before theirs; a save that took the
    /// Authorizations first and then waited for the Order met such a read halfway, and on SQL
    /// Server the two deadlocked. Taken in the order the read takes them, the rows cannot form
    /// that cycle. Nor can the finalizations of one Order among themselves: every other one waits
    /// at the Order's row, finds it changed once the first has committed, and writes nothing else,
    /// while the first does not come back to the Order's row. The intent inserts no row, so a
    /// lost race only has rows to reload. They are reloaded before the transaction is rolled back,
    /// which reads what the other writer committed either way; the Order, which this transaction
    /// may have written by then, is reloaded once more after it.
    /// </remarks>
    /// <param name="order">The Order, with its Authorizations, loaded through this store's context.</param>
    /// <param name="account">The Account that ordered it, loaded through this store's context.</param>
    /// <param name="cancellationToken">Cancels the database work.</param>
    public async Task<bool> TrySaveIntentAsync(Order order, Account account, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(order);

        // Stryker disable once Boolean: no synchronization context here, so ConfigureAwait(true) is equivalent
        await using IDbContextTransaction transaction = await database.Database
            .BeginTransactionAsync(cancellationToken)
            .ConfigureAwait(false);

        // The Order alone: lost here, nothing has been written, and every row read is reloaded.
        // Stryker disable once Boolean: no synchronization context here, so ConfigureAwait(true) is equivalent
        if (!await database.TrySaveChangesAsync(cancellationToken).ConfigureAwait(false))
        {
            return false;
        }

        foreach (Authorization authorization in order.Authorizations)
        {
            database.RequireUnchanged(authorization);
        }

        database.RequireUnchanged(account);

        try
        {
            // Stryker disable once Boolean: no synchronization context here, so ConfigureAwait(true) is equivalent
            await database.SaveChangesAsync(cancellationToken).ConfigureAwait(false);
        }
        catch (DbUpdateConcurrencyException)
        {
            // Stryker disable once Boolean: no synchronization context here, so ConfigureAwait(true) is equivalent
            await database.ForgetLostRaceAsync(cancellationToken).ConfigureAwait(false);
            // Stryker disable once Boolean: no synchronization context here, so ConfigureAwait(true) is equivalent
            await transaction.RollbackAsync(cancellationToken).ConfigureAwait(false);

            // Read inside the transaction, the Order was this transaction's own write.
            // Stryker disable once Boolean: no synchronization context here, so ConfigureAwait(true) is equivalent
            await database.Entry(order).ReloadAsync(cancellationToken).ConfigureAwait(false);

            return false;
        }

        // Stryker disable once Boolean: no synchronization context here, so ConfigureAwait(true) is equivalent
        await transaction.CommitAsync(cancellationToken).ConfigureAwait(false);

        return true;
    }

    /// <summary>
    /// Records the issuance of the Order's certificate: stores the Chain Certificates not stored
    /// yet, then saves the Issuance Record and its cached chain together with the Order going valid
    /// and the Predecessor Certificate marked replaced. A save lost to another writer stores
    /// nothing. A save that throws may still have committed, so the database is asked on a context
    /// of its own; what the save left pending in the request's context is then taken as saved or
    /// discarded, as the answer says.
    /// </summary>
    /// <remarks>
    /// The Diagnostic Log lines of the commit are written to <paramref name="logger"/>, the
    /// finalization's own, under its category: a Chain Certificate that could not be stored, a
    /// record that could not be looked up again, and which way a save that threw went. A record
    /// that is not stored has the caller fail the Order and revoke the certificate, as the line
    /// written then says.
    /// </remarks>
    /// <param name="order">The processing Order, loaded through this store's context.</param>
    /// <param name="issuance">The Issuance Record, its cached chain and the Chain Certificates to store.</param>
    /// <param name="predecessor">The Predecessor Certificate the Order's Replacement Claim names, or null when it names none.</param>
    /// <param name="clock">What the moment the Predecessor Certificate is marked replaced is read from.</param>
    /// <param name="logger">The finalization's logger.</param>
    /// <param name="cancellationToken">Cancels the database work.</param>
    public async Task<IssuanceRecordCommit> TryRecordIssuanceAsync(
        Order order,
        NewIssuanceRecord issuance,
        PredecessorCertificateId? predecessor,
        TimeProvider clock,
        ILogger logger,
        CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(order);

        IssuanceRecord record = issuance.Record;

        // The Chain Certificates go first, each in a statement of its own, so that nothing about
        // them, a farm node storing the same one at the same moment included (ADR 0025), can cost
        // the Issuance Record of a certificate the Certification Authority has already issued. One
        // that could not be stored leaves the certificate resource to ask the Certification
        // Authority, as it does once the cache is gone (ADR 0022). The store hands back what EF Core
        // reports as an update failure; anything it throws, such as a dropped connection, is a
        // failed insert all the same. Were the database really down, the save of the record would
        // then fail too, and that is handled below.
        Exception? failure;

        try
        {
            // Stryker disable once Boolean: no synchronization context here, so ConfigureAwait(true) is equivalent
            failure = await new ChainCertificateStore(database, options).AddIfAbsentAsync(issuance.ChainCertificates, cancellationToken).ConfigureAwait(false);
        }
        catch (Exception exception)
        {
            failure = exception;
        }

        if (failure is not null)
        {
            Log.ChainCertificateNotStored(logger, failure, record.SerialNumber, record.RequestId, order.CertificationAuthorityName!, order.Id);
        }

        IssuanceRecord? replaced = null;
        bool saved;

        try
        {
            database.IssuanceRecords.Add(record);
            database.CachedChains.Add(issuance.CachedChain);

            // Still processing here: a lost save at a switch of Certification Authority ends the
            // submission before this point. An Order the orphan sweep failed during this submission
            // is found by the save below, which is then lost and takes the revocation branch.
            order.Issue(record.Id);

            // The Predecessor Certificate is marked replaced in the same save as the Order that
            // replaced it, so that nothing is ever recorded as replaced by an Order that was not
            // stored. A claim another Order won in the meantime leaves the first answer standing.
            // Stryker disable once Boolean: no synchronization context here, so ConfigureAwait(true) is equivalent
            replaced = await FindPredecessorAsync(predecessor, cancellationToken).ConfigureAwait(false);
            replaced?.MarkReplaced(clock.GetUtcNow().UtcDateTime);

            // Stryker disable once Boolean: no synchronization context here, so ConfigureAwait(true) is equivalent
            saved = await database.TrySaveChangesAsync(cancellationToken).ConfigureAwait(false);
        }
        catch (Exception exception)
        {
            // A save that threw may still have committed: the connection can drop between the
            // commit and its acknowledgement. Only the database can say which, so the record is
            // looked for on a context of its own (ADR 0061).
            // Stryker disable once Boolean: no synchronization context here, so ConfigureAwait(true) is equivalent
            if (!await IsStoredAfterAllAsync(record, order, logger, cancellationToken).ConfigureAwait(false))
            {
                // The certificate exists at the Certification Authority, and its Issuance Record could
                // not be written: the database at its size cap, unreachable for a moment, or refusing
                // the row. The record and the Predecessor Certificate's mark go unsaved, so that
                // failing the Order can still be saved.
                Log.IssuanceRecordNotSaved(
                    logger,
                    exception,
                    record.SerialNumber,
                    record.RequestId,
                    order.CertificationAuthorityName!,
                    order.Id);

                database.DiscardPendingChanges();

                return new IssuanceRecordCommit.NotRecorded(exception);
            }

            // The save committed and only its acknowledgement was lost. The record, the Order going
            // valid and the Predecessor Certificate's mark are all stored, so this is an issuance
            // like any other: nothing is discarded or saved again, and nothing is revoked.
            Log.IssuanceRecordSavedDespiteFailure(
                logger,
                exception,
                record.SerialNumber,
                record.RequestId,
                order.CertificationAuthorityName!,
                order.Id);

            // A save that throws leaves its changes pending even when the database committed them.
            // They are taken as saved, so that no later save in this request inserts the record again.
            database.AcceptPendingChanges();
            saved = true;
        }

        return saved ? new IssuanceRecordCommit.Recorded(replaced) : new IssuanceRecordCommit.LostToAnotherWriter();
    }

    /// <summary>
    /// Whether the Issuance Record whose save threw was stored after all. A database that cannot be
    /// asked counts as not stored: an outage is far more common than a commit whose acknowledgement
    /// was lost, and a certificate nothing may account for is revoked rather than left valid. The
    /// Audit Event then names its serial number, should the record turn out to be there: a
    /// <c>valid</c> Order with a revoked certificate remains possible only when the commit lands,
    /// the connection drops, and the database is still unreachable a moment later.
    /// No EF Core execution strategy is used for this instead: turning one on would change every
    /// save and require wrapping each explicit transaction.
    /// </summary>
    private async Task<bool> IsStoredAfterAllAsync(IssuanceRecord record, Order order, ILogger logger, CancellationToken cancellationToken)
    {
        try
        {
            // Stryker disable once Boolean: no synchronization context here, so ConfigureAwait(true) is equivalent
            return await new IssuanceRecordStore(database, options).IsStoredAsync(record.Id, cancellationToken).ConfigureAwait(false);
        }
        catch (Exception exception)
        {
            Log.IssuanceRecordNotChecked(
                logger,
                exception,
                record.SerialNumber,
                record.RequestId,
                order.CertificationAuthorityName!,
                order.Id);

            return false;
        }
    }

    /// <summary>
    /// The Issuance Record of the Order's Predecessor Certificate, or null when the Order named
    /// none — or when what it named is no longer on record, which retention can do to a
    /// certificate that expired while its replacement was in flight.
    /// </summary>
    private async Task<IssuanceRecord?> FindPredecessorAsync(PredecessorCertificateId? predecessor, CancellationToken cancellationToken)
    {
        if (predecessor is null)
        {
            return null;
        }

        // Stryker disable once Boolean: no synchronization context here, so ConfigureAwait(true) is equivalent
        return await new IssuanceRecordStore(database, options)
            .FindByIssuerKeyIdentifierAndSerialNumberAsync(
                predecessor.IssuerKeyIdentifier,
                predecessor.SerialNumber,
                cancellationToken)
            .ConfigureAwait(false);
    }

    /// <summary>
    /// Takes what a save that threw but had committed left pending as saved: the Issuance Record,
    /// the Order going valid and a Predecessor Certificate's mark are stored already, so that no
    /// later save writes them again.
    /// </summary>
    public void AcceptPendingChanges() => database.AcceptPendingChanges();

    /// <summary>
    /// The lines <see cref="TryRecordIssuanceAsync"/> writes, to the finalization's logger: their
    /// event names and texts are the finalization's.
    /// </summary>
    private static partial class Log
    {
        [LoggerMessage(
            Level = LogLevel.Warning,
            Message = "A Chain Certificate of certificate {SerialNumber} (request {RequestId}) from Certification Authority " +
                "{CertificationAuthority}, issued for Order {OrderId}, could not be stored. The certificate was delivered and its " +
                "Issuance Record is kept; a download of it is answered from the Certification Authority instead of the cache.")]
        public static partial void ChainCertificateNotStored(
            ILogger logger,
            Exception exception,
            string serialNumber,
            int requestId,
            string certificationAuthority,
            string orderId);

        [LoggerMessage(
            Level = LogLevel.Error,
            Message = "The Issuance Record of certificate {SerialNumber} (request {RequestId}) from Certification Authority " +
                "{CertificationAuthority}, issued for Order {OrderId}, could not be saved. The Order is failed, and revoking the " +
                "certificate is attempted unless revocation is disabled.")]
        public static partial void IssuanceRecordNotSaved(
            ILogger logger,
            Exception exception,
            string serialNumber,
            int requestId,
            string certificationAuthority,
            string orderId);

        [LoggerMessage(
            Level = LogLevel.Warning,
            Message = "The save of the Issuance Record of certificate {SerialNumber} (request {RequestId}) from Certification " +
                "Authority {CertificationAuthority}, issued for Order {OrderId}, reported a failure, but the record had been " +
                "stored. The certificate is delivered and the Order is valid.")]
        public static partial void IssuanceRecordSavedDespiteFailure(
            ILogger logger,
            Exception exception,
            string serialNumber,
            int requestId,
            string certificationAuthority,
            string orderId);

        [LoggerMessage(
            Level = LogLevel.Warning,
            Message = "Whether the Issuance Record of certificate {SerialNumber} (request {RequestId}) from Certification " +
                "Authority {CertificationAuthority}, issued for Order {OrderId}, was stored after its save reported a failure " +
                "could not be checked. It is taken as not stored.")]
        public static partial void IssuanceRecordNotChecked(
            ILogger logger,
            Exception exception,
            string serialNumber,
            int requestId,
            string certificationAuthority,
            string orderId);
    }
}
