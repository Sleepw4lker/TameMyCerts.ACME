using Microsoft.EntityFrameworkCore;
using TameMyCerts.Acme.Domain.Directory;
using TameMyCerts.Acme.Domain.Issuance;
using TameMyCerts.Acme.Domain.Renewal;

namespace TameMyCerts.Acme.Persistence.Stores;

/// <summary>
/// Issuance Records: the certificate resource reads them, issuance writes them with the Order they
/// complete, and revocation finds them by the certificate presented and marks them.
/// </summary>
/// <param name="database">The request's context, which reads and writes.</param>
/// <param name="options">
/// What a context of its own is opened with to ask whether a record is stored, so that the answer
/// is the database's and not what the request's context still holds.
/// </param>
public sealed class IssuanceRecordStore(AcmeDbContext database, DbContextOptions<AcmeDbContext> options)
{
    /// <summary>
    /// The Issuance Records one batch of the retention sweep deletes: a row lock in each of the
    /// table's eight indexes, and those of the cached chains that go with them, well below the
    /// 5,000 locks at which SQL Server takes a lock on the whole table (ADR 0021).
    /// </summary>
    public const int RetentionBatchSize = 400;

    /// <summary>
    /// The cached chains one batch of the cache sweep deletes: a row lock in each of the table's
    /// two indexes, well below the 5,000 locks at which SQL Server takes a lock on the whole table
    /// (ADR 0021).
    /// </summary>
    public const int CachedChainBatchSize = 1000;

    /// <summary>
    /// The Issuance Records one statement of the daily evaluation settles: a row lock in the table
    /// and two in the index on the renewal notice, whose key it changes, for each, well below the
    /// 5,000 locks at which SQL Server takes a lock on the whole table.
    /// </summary>
    public const int RenewalSettlementBatchSize = 1000;

    /// <summary>
    /// The Issuance Records one statement of the daily evaluation moves the renewal notice of, by
    /// their identifiers: as many parameters, far below the 2,100 SQL Server takes in one
    /// statement, and three row locks for each, as for <see cref="RenewalSettlementBatchSize"/>.
    /// </summary>
    public const int RenewalNoticeBatchSize = 500;

    /// <summary>
    /// Whether the Issuance Record with this identifier is stored, as a context of its own reads
    /// it: what settles whether a save that threw had committed after all. A database that cannot
    /// be reached throws.
    /// </summary>
    public async Task<bool> IsStoredAsync(string id, CancellationToken cancellationToken)
    {
        await using AcmeDbContext reader = new(options);

        // Stryker disable once Boolean: no synchronization context here, so ConfigureAwait(true) is equivalent
        return await reader.IssuanceRecords.AnyAsync(record => record.Id == id, cancellationToken).ConfigureAwait(false);
    }

    /// <summary>The Issuance Record with this identifier, which is the certificate resource's, if there is one.</summary>
    public Task<IssuanceRecord?> FindByIdAsync(string id, CancellationToken cancellationToken) =>
        database.IssuanceRecords.SingleOrDefaultAsync(record => record.Id == id, cancellationToken);

    /// <summary>The record of the certificate with this SHA-256 thumbprint (uppercase hex), if this ACME Server issued it.</summary>
    public Task<IssuanceRecord?> FindByCertificateThumbprintAsync(string thumbprint, CancellationToken cancellationToken) =>
        database.IssuanceRecords.SingleOrDefaultAsync(record => record.CertificateThumbprint == thumbprint, cancellationToken);

    /// <summary>
    /// The record of the certificate a renewal information query names (RFC 9773): by the key
    /// identifier of its issuer and its serial number, both uppercase hex. Serial numbers are
    /// unique per issuer only, so neither coordinate finds a certificate alone.
    /// </summary>
    public Task<IssuanceRecord?> FindByIssuerKeyIdentifierAndSerialNumberAsync(
        string issuerKeyIdentifier,
        string serialNumber,
        CancellationToken cancellationToken) =>
        database.IssuanceRecords.SingleOrDefaultAsync(
            record => record.IssuerKeyIdentifier == issuerKeyIdentifier && record.SerialNumber == serialNumber,
            cancellationToken);

    /// <summary>
    /// When each certificate for this Identifier set (<c>Identifier.SetHash</c>) was issued, at or
    /// after <paramref name="since"/>, oldest first, whichever Account ordered it and whether or not
    /// it was revoked since: what the duplicate certificate limit counts (ADR 0076).
    /// </summary>
    // Stryker disable once Boolean: no synchronization context here, so ConfigureAwait(true) is equivalent
    public async Task<IReadOnlyList<DateTime>> IssuedSinceAsync(
        string identifierSetHash,
        DateTime since,
        CancellationToken cancellationToken) =>
        await database.IssuanceRecords
            .Where(record => record.IdentifierSetHash == identifierSetHash && record.IssuedAtUtc >= since)
            .OrderBy(record => record.IssuedAtUtc)
            .Select(record => record.IssuedAtUtc)
            .ToListAsync(cancellationToken)
            .ConfigureAwait(false);

    /// <summary>
    /// The record of the certificate an Order of this Account for exactly this Identifier set
    /// (<c>Identifier.SetHash</c>) renews and that can still grant the Renewal Exemption (ADR 0049):
    /// the Account's own, expiring after <paramref name="expiresAfter"/>, and not yet asked for its
    /// exemption; the most recently issued one when there are several, or null when there is none.
    /// Read through the request's context, so that the exemption can be marked on it.
    /// </summary>
    public Task<IssuanceRecord?> FindRenewableAsync(
        string accountId,
        string identifierSetHash,
        DateTime expiresAfter,
        CancellationToken cancellationToken) =>
        database.IssuanceRecords
            .Where(record => record.IdentifierSetHash == identifierSetHash
                && record.AccountId == accountId
                && record.NotAfterUtc > expiresAfter
                && record.RenewalExemptionGrantedAtUtc == null)
            .OrderByDescending(record => record.IssuedAtUtc)
            .FirstOrDefaultAsync(cancellationToken);

    /// <summary>
    /// Settles, without a word, the <paramref name="limit"/> records whose Renewal Window opened
    /// earliest, at or before <paramref name="now"/>, of those that nothing has been written about
    /// yet, where the certificate was revoked or a later certificate for exactly its Identifier set
    /// was issued and not revoked, whichever Account ordered it (ADR 0009), and with them every other
    /// whose window opened with the last of them: one batch, which leaves the rest to the next.
    /// Returns how many were settled; fewer than the limit means none is left.
    /// </summary>
    /// <remarks>
    /// Two statements, as a batch of the retention sweep (<see cref="RetentionBatch"/>): the first
    /// reads the Renewal Window of the batch's last record in the order of the index on the renewal
    /// notice, and the second settles every due record up to it, with no limit, over a seek of the
    /// same range rather than a subquery joined back to the table by the identifier. The index
    /// includes what the statements ask of a record, and the later certificate is found in the index
    /// on the Identifier set, which includes the revocation, so that only the rows changed are read.
    /// </remarks>
    public async Task<int> SettleRenewedAsync(DateTime now, int limit, CancellationToken cancellationToken)
    {
        // Stryker disable once Boolean: no synchronization context here, so ConfigureAwait(true) is equivalent
        IQueryable<IssuanceRecord> batch = await database.IssuanceRecords
            .Where(record => record.RenewalNotice == RenewalNotice.None
                && record.RenewalWindowOpensAtUtc <= now
                && (record.RevokedAtUtc != null
                    || database.IssuanceRecords.Any(later => later.IdentifierSetHash == record.IdentifierSetHash
                        && later.IssuedAtUtc > record.IssuedAtUtc
                        && later.RevokedAtUtc == null)))
            .OldestAsync(record => record.RenewalWindowOpensAtUtc, limit, cancellationToken)
            .ConfigureAwait(false);

        // Stryker disable once Boolean: no synchronization context here, so ConfigureAwait(true) is equivalent
        return await batch
            .ExecuteUpdateAsync(setters => setters.SetProperty(record => record.RenewalNotice, RenewalNotice.Resolved), cancellationToken)
            .ConfigureAwait(false);
    }

    /// <summary>
    /// The records the daily evaluation of certificates not renewed decides about: Renewal Window
    /// opened at or before <paramref name="now"/>, and not yet expired or resolved as far as the
    /// Admin Events go; each with the latest certificate issued after it for exactly its Identifier
    /// set and not revoked, if any (ADR 0009).
    /// </summary>
    // Stryker disable once Boolean: no synchronization context here, so ConfigureAwait(true) is equivalent
    public async Task<IReadOnlyList<RenewalCandidate>> RenewalCandidatesAsync(DateTime now, CancellationToken cancellationToken) =>
        await database.IssuanceRecords
            .AsNoTracking()
            .Where(record => (record.RenewalNotice == RenewalNotice.None
                    || record.RenewalNotice == RenewalNotice.Overdue
                    || record.RenewalNotice == RenewalNotice.Expiring)
                && record.RenewalWindowOpensAtUtc <= now)
            .Select(record => new RenewalCandidate(
                record.Id,
                record.AccountId,
                record.Identifiers,
                record.CertificationAuthorityName,
                record.SerialNumber,
                record.IssuedAtUtc,
                record.NotAfterUtc,
                record.RenewalWindowOpensAtUtc,
                record.RevocationReason,
                record.RenewalNotice,
                // Stryker disable once Linq: First and FirstOrDefault translate to the same scalar subquery, which reads null when no row matches, on SQLite and on SQL Server alike; the order it takes is asserted by A_renewal_candidate_names_the_latest_unrevoked_certificate_issued_after_it_for_its_Identifier_set
                database.IssuanceRecords
                    .Where(later => later.IdentifierSetHash == record.IdentifierSetHash
                        && later.IssuedAtUtc > record.IssuedAtUtc
                        && later.RevokedAtUtc == null)
                    .OrderByDescending(later => later.IssuedAtUtc)
                    .Select(later => later.SerialNumber)
                    .FirstOrDefault()))
            .ToListAsync(cancellationToken)
            .ConfigureAwait(false);

    /// <summary>
    /// The Identifiers of every certificate issued after <paramref name="after"/> and not revoked,
    /// read as they come: what tells whether a later certificate covers a name another one dropped.
    /// One range of the clustered index on the issue time.
    /// </summary>
    public IAsyncEnumerable<IssuedIdentifiers> UnrevokedIssuedAfterAsync(DateTime after) =>
        database.IssuanceRecords
            .AsNoTracking()
            .Where(record => record.IssuedAtUtc > after && record.RevokedAtUtc == null)
            .Select(record => new IssuedIdentifiers(record.Identifiers, record.SerialNumber, record.IssuedAtUtc))
            .AsAsyncEnumerable();

    /// <summary>
    /// The certificates that expire after <paramref name="now"/> and were neither revoked nor
    /// replaced, counted by the OID of the Certificate Template they were issued from and by their
    /// key: what tells which templates no longer accept the keys their certificates hold (ADR 0012).
    /// One range of the index on the expiry, grouped into a row per template and kind of key.
    /// </summary>
    // Stryker disable once Boolean: no synchronization context here, so ConfigureAwait(true) is equivalent
    public async Task<IReadOnlyList<IssuedKeyCount>> UnexpiredKeyCountsAsync(DateTime now, CancellationToken cancellationToken) =>
        await Unexpired(now)
            .GroupBy(record => new { record.CertificateTemplateOid, record.KeyAlgorithmOid, record.RsaKeySize })
            .Select(group => new IssuedKeyCount(group.Key.CertificateTemplateOid, group.Key.KeyAlgorithmOid, group.Key.RsaKeySize, group.Count()))
            .ToListAsync(cancellationToken)
            .ConfigureAwait(false);

    /// <summary>
    /// The Accounts holding a certificate counted by <see cref="UnexpiredKeyCountsAsync"/> that was
    /// issued from the Certificate Template with this OID for one of these kinds of keys, each once,
    /// in ordinal order.
    /// </summary>
    public async Task<IReadOnlyList<string>> AccountsHoldingAsync(
        string certificateTemplateOid,
        IReadOnlyCollection<KeyShape> keys,
        DateTime now,
        CancellationToken cancellationToken)
    {
        // Stryker disable once Boolean: no synchronization context here, so ConfigureAwait(true) is equivalent
        var held = await Unexpired(now)
            .Where(record => record.CertificateTemplateOid == certificateTemplateOid)
            .Select(record => new { record.AccountId, record.KeyAlgorithmOid, record.RsaKeySize })
            .Distinct()
            .ToListAsync(cancellationToken)
            .ConfigureAwait(false);

        return
        [
            .. held
                .Where(holding => keys.Contains(KeyShape.Recorded(holding.KeyAlgorithmOid, holding.RsaKeySize)))
                .Select(holding => holding.AccountId)
                .Distinct(StringComparer.Ordinal)
                .Order(StringComparer.Ordinal),
        ];
    }

    /// <summary>
    /// Moves the renewal notice of these records from <paramref name="from"/> to
    /// <paramref name="to"/>, each unless it has moved meanwhile, and returns the identifiers of
    /// those this call moved: of two nodes evaluating together, one writes each Admin Event. One
    /// statement for every <see cref="RenewalNoticeBatchSize"/> records.
    /// </summary>
    /// <remarks>
    /// <para>
    /// A batch is the records next to each other in the order of their Renewal Window, and its
    /// statement names, besides their identifiers, the range of the index on the renewal notice
    /// that holds them: whichever index SQL Server reads the batch through, it reads that range or
    /// the identifiers, never the whole notice, which in a mass case is most of the table and
    /// would have its locks escalated to the table's.
    /// </para>
    /// <para>
    /// A statement that moved every record of its batch moved them all for this call. One that
    /// moved fewer met records another node had moved first, and which of the batch it moved is
    /// read back by <paramref name="movedBy"/>, which it wrote with the notice: whoever moved a
    /// record last wrote theirs, so the records still carrying this call's are the ones it moved.
    /// </para>
    /// </remarks>
    /// <param name="records">The records, as the evaluation read them, each once.</param>
    /// <param name="from">The notice each must still have.</param>
    /// <param name="to">The notice it moves to.</param>
    /// <param name="movedBy">The correlation identifier of the evaluation, which no other evaluation shares.</param>
    /// <param name="cancellationToken">Cancels the statements.</param>
    public async Task<IReadOnlyList<string>> TryMoveRenewalNoticesAsync(
        IReadOnlyCollection<RenewalCandidate> records,
        RenewalNotice from,
        RenewalNotice to,
        string movedBy,
        CancellationToken cancellationToken)
    {
        List<string> moved = [];

        foreach (NoticeBatch batch in NoticeBatch.Of(records))
        {
            // Stryker disable once Boolean: no synchronization context here, so ConfigureAwait(true) is equivalent
            int count = await InBatch(batch, from)
                .ExecuteUpdateAsync(
                    setters => setters
                        .SetProperty(record => record.RenewalNotice, to)
                        .SetProperty(record => record.RenewalNoticeMovedBy, movedBy),
                    cancellationToken)
                .ConfigureAwait(false);

            if (count == batch.Ids.Length)
            {
                moved.AddRange(batch.Ids);
                continue;
            }

            // Stryker disable once Boolean: no synchronization context here, so ConfigureAwait(true) is equivalent
            moved.AddRange(await InBatch(batch, to)
                .Where(record => record.RenewalNoticeMovedBy == movedBy)
                .Select(record => record.Id)
                .ToListAsync(cancellationToken)
                .ConfigureAwait(false));
        }

        return moved;
    }

    /// <summary>
    /// Takes back the move of <see cref="TryMoveRenewalNoticesAsync"/> for these records, whose
    /// Admin Event was not written: from <paramref name="from"/>, where that call moved them, to
    /// <paramref name="to"/>, where they were, each unless it has moved again meanwhile, so that
    /// the next evaluation decides about them afresh. In the same batches.
    /// </summary>
    public async Task MoveRenewalNoticesBackAsync(IReadOnlyCollection<RenewalCandidate> records, RenewalNotice from, RenewalNotice to, CancellationToken cancellationToken)
    {
        foreach (NoticeBatch batch in NoticeBatch.Of(records))
        {
            // Stryker disable once Boolean: no synchronization context here, so ConfigureAwait(true) is equivalent
            await InBatch(batch, from)
                .ExecuteUpdateAsync(
                    setters => setters
                        .SetProperty(record => record.RenewalNotice, to)
                        .SetProperty(record => record.RenewalNoticeMovedBy, (string?)null),
                    cancellationToken)
                .ConfigureAwait(false);
        }
    }

    /// <summary>
    /// The cached chain of the Issuance Record with this identifier, while the cache still holds
    /// it (ADR 0022). Read only: nothing changes a cached chain, the sweep deletes it whole.
    /// </summary>
    public Task<CachedChain?> FindCachedChainAsync(string issuanceRecordId, CancellationToken cancellationToken) =>
        database.CachedChains
            .AsNoTracking()
            .SingleOrDefaultAsync(cachedChain => cachedChain.IssuanceRecordId == issuanceRecordId, cancellationToken);

    /// <summary>
    /// Deletes the cached chains that fell due at or before <paramref name="cachedUntil"/>, oldest
    /// first and no more than <paramref name="limit"/>: one batch of the cache sweep (ADR 0021).
    /// The Issuance Records stay. Returns how many went.
    /// </summary>
    public Task<int> DeleteCachedChainsDueBeforeAsync(DateTime cachedUntil, int limit, CancellationToken cancellationToken) =>
        database.CachedChains
            .Where(cachedChain => cachedChain.CachedUntilUtc <= cachedUntil)
            .DeleteOldestAsync(cachedChain => cachedChain.CachedUntilUtc, limit, cancellationToken);

    /// <summary>
    /// Deletes the records of certificates that expired at or before <paramref name="expiredBefore"/>,
    /// oldest first and no more than <paramref name="limit"/>: one batch of the retention sweep
    /// (ADR 0021). Returns how many went. A chain still cached for one of them goes with it, by the
    /// database's cascade.
    /// </summary>
    public Task<int> DeleteExpiredBeforeAsync(DateTime expiredBefore, int limit, CancellationToken cancellationToken) =>
        database.IssuanceRecords
            .Where(record => record.NotAfterUtc <= expiredBefore)
            .DeleteOldestAsync(record => record.NotAfterUtc, limit, cancellationToken);

    /// <summary>
    /// Stages a new Issuance Record. It is saved with the Order that goes valid, in the same save,
    /// so that an Order is never valid without its record or the other way round.
    /// </summary>
    public void Add(IssuanceRecord record) => database.IssuanceRecords.Add(record);

    /// <summary>
    /// Stages the cached chain of a new Issuance Record, to be saved with the record in the same
    /// save, which inserts the record first.
    /// </summary>
    public void Add(CachedChain cachedChain) => database.CachedChains.Add(cachedChain);

    /// <summary>
    /// Marks the record revoked in the database, unless it is marked already, and returns whether
    /// this call marked it. The update is conditional on the row rather than on what was read, so
    /// that of two revocations of one certificate exactly one marks it, and it touches the two
    /// columns of the mark only: the record carries no concurrency token, and the other writers of
    /// it (replacement, the Renewal Exemption, renewal information) neither fail it nor are failed
    /// by it.
    /// A database that cannot be reached throws.
    /// </summary>
    public async Task<bool> TryMarkRevokedAsync(
        IssuanceRecord record,
        RevocationReason reason,
        DateTime now,
        CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(record);

        // Stryker disable once Boolean: no synchronization context here, so ConfigureAwait(true) is equivalent
        int marked = await database.IssuanceRecords
            .Where(stored => stored.Id == record.Id && stored.RevokedAtUtc == null)
            .ExecuteUpdateAsync(
                setters => setters
                    .SetProperty(stored => stored.RevokedAtUtc, now)
                    .SetProperty(stored => stored.RevocationReason, reason),
                cancellationToken)
            .ConfigureAwait(false);

        if (marked is 0)
        {
            return false;
        }

        // Already written: a later save of this record for another reason must not write it again.
        record.Revoke(reason, now);
        database.MarkSaved(record, tracked => tracked.RevokedAtUtc, now);
        database.MarkSaved(record, tracked => tracked.RevocationReason, reason);

        return true;
    }

    /// <summary>Saves the changes made to loaded Issuance Records.</summary>
    public Task SaveAsync(CancellationToken cancellationToken) => database.SaveChangesAsync(cancellationToken);

    /// <summary>The records of the batch that still have this notice, sought by the range of the index on the notice they are in.</summary>
    private IQueryable<IssuanceRecord> InBatch(NoticeBatch batch, RenewalNotice notice) =>
        database.IssuanceRecords
            .Where(record => record.RenewalNotice == notice
                && record.RenewalWindowOpensAtUtc >= batch.Earliest
                && record.RenewalWindowOpensAtUtc <= batch.Latest
                && batch.Ids.Contains(record.Id));

    private IQueryable<IssuanceRecord> Unexpired(DateTime now) =>
        database.IssuanceRecords
            .AsNoTracking()
            .Where(record => record.NotAfterUtc > now && record.RevokedAtUtc == null && record.ReplacedAtUtc == null);

    /// <summary>
    /// The identifiers of up to <see cref="RenewalNoticeBatchSize"/> records next to each other in
    /// the order of their Renewal Window, with the first and the last window among them.
    /// </summary>
    private sealed record NoticeBatch(string[] Ids, DateTime Earliest, DateTime Latest)
    {
        public static IEnumerable<NoticeBatch> Of(IEnumerable<RenewalCandidate> records) =>
            records
                .OrderBy(record => record.RenewalWindowOpensAtUtc)
                .Chunk(RenewalNoticeBatchSize)
                .Select(batch => new NoticeBatch(
                    [.. batch.Select(record => record.Id)],
                    batch[0].RenewalWindowOpensAtUtc,
                    batch[^1].RenewalWindowOpensAtUtc));
    }
}
