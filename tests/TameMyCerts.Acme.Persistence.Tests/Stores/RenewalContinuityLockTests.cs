using System.Data.Common;
using System.Globalization;
using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Diagnostics;
using Microsoft.EntityFrameworkCore.Storage;
using TameMyCerts.Acme.Domain.Issuance;
using TameMyCerts.Acme.Domain.Renewal;
using TameMyCerts.Acme.Persistence.Stores;
using TameMyCerts.Acme.Tests;

namespace TameMyCerts.Acme.Persistence.Tests.Stores;

/// <summary>
/// The daily evaluation of certificates not renewed never locks the Issuance Records as a whole
/// on SQL Server, however many certificates it settles or moves at once: each statement takes a
/// bounded batch, whose row locks stay well below the 5,000 at which the engine escalates to a
/// table lock, which would hold every finalize, certificate download and renewal information
/// request until it committed. The locks of one batch are read from <c>sys.dm_tran_locks</c>
/// inside its transaction, and a whole run of more than 5,000 records is checked against the
/// table's count of lock escalations, on the server the SQL Server tier provides.
/// </summary>
public sealed class RenewalContinuityLockTests : IDisposable
{
    /// <summary>More than the 5,000 locks one statement escalates at, even at one lock a record.</summary>
    private const int Due = 6000;

    private readonly TestDatabase _database = new();
    private readonly SentStatements _sent = new();

    public void Dispose() => _database.Dispose();

    private DateTime Now => _database.Clock.GetUtcNow().UtcDateTime;

    [Fact]
    public async Task A_settlement_batch_updates_its_rows_in_place_and_locks_no_table()
    {
        await SeedAsync();

        await AssertBatchLocksNoTableAsync(
            context => Store(context).SettleRenewedAsync(Now, IssuanceRecordStore.RenewalSettlementBatchSize, TestContext.Current.CancellationToken),
            IssuanceRecordStore.RenewalSettlementBatchSize);

        // A plain UPDATE of the range the statement seeks, up to the Renewal Window of the batch's
        // last record: no TOP, whose choice among records tied there would be the plan's, and no
        // subquery joined back to the table by the identifier, which would scan that identifier's
        // whole index.
        string update = Assert.Single(_sent.Texts, text => text.StartsWith("UPDATE", StringComparison.Ordinal));
        Assert.StartsWith("UPDATE [", update, StringComparison.Ordinal);
        Assert.DoesNotContain("TOP(", update, StringComparison.Ordinal);
        Assert.DoesNotContain(" IN (", update, StringComparison.Ordinal);
    }

    [Fact]
    public async Task Settling_more_than_five_thousand_records_escalates_no_lock()
    {
        await SeedAsync();
        long escalations = await EscalationsAsync();

        await using (AcmeDbContext context = _database.NewContext())
        {
            IssuanceRecordStore store = Store(context);

            while (await store.SettleRenewedAsync(Now, IssuanceRecordStore.RenewalSettlementBatchSize, TestContext.Current.CancellationToken)
                == IssuanceRecordStore.RenewalSettlementBatchSize)
            {
            }
        }

        Assert.Equal(escalations, await EscalationsAsync());
        Assert.Equal(Due, await CountAsync(RenewalNotice.Resolved));
    }

    [Fact]
    public async Task A_batch_of_notice_moves_locks_no_table()
    {
        await SeedAsync(revokedOrRenewed: false);
        IReadOnlyList<RenewalCandidate> due = await CandidatesAsync();

        // The batch the store forms first: the earliest Renewal Windows.
        await AssertBatchLocksNoTableAsync(
            async context => (await Store(context).TryMoveRenewalNoticesAsync(
                [.. due.OrderBy(candidate => candidate.RenewalWindowOpensAtUtc).Take(IssuanceRecordStore.RenewalNoticeBatchSize)],
                RenewalNotice.None,
                RenewalNotice.Overdue,
                "0123456789abcdef",
                TestContext.Current.CancellationToken)).Count,
            IssuanceRecordStore.RenewalNoticeBatchSize);
    }

    [Fact]
    public async Task Moving_the_notices_of_more_than_five_thousand_records_and_back_escalates_no_lock()
    {
        await SeedAsync(revokedOrRenewed: false);
        IReadOnlyList<RenewalCandidate> due = await CandidatesAsync();
        long escalations = await EscalationsAsync();

        await using (AcmeDbContext context = _database.NewContext(_sent))
        {
            IssuanceRecordStore store = Store(context);

            Assert.Equal(Due, (await store.TryMoveRenewalNoticesAsync(due, RenewalNotice.None, RenewalNotice.Overdue, "0123456789abcdef", TestContext.Current.CancellationToken)).Count);
            Assert.Equal(Due, await CountAsync(RenewalNotice.Overdue));

            await store.MoveRenewalNoticesBackAsync(due, RenewalNotice.Overdue, RenewalNotice.None, TestContext.Current.CancellationToken);
        }

        Assert.Equal(escalations, await EscalationsAsync());
        Assert.Equal(Due, await CountAsync(RenewalNotice.None));
        Assert.Equal(2 * ((Due + IssuanceRecordStore.RenewalNoticeBatchSize - 1) / IssuanceRecordStore.RenewalNoticeBatchSize), _sent.Texts.Count(text => text.StartsWith("UPDATE", StringComparison.Ordinal)));
    }

    private static void SkipUnlessSqlServer() =>
        Assert.SkipWhen(TestDatabaseConnection.SqlServer is null, "Set " + TestDatabaseConnection.SqlServerVariable + " to run against SQL Server.");

    private static string RecordId(int index) => index.ToString("x32", CultureInfo.InvariantCulture);

    private IssuanceRecordStore Store(AcmeDbContext context) => new(context, _database.Options());

    private async Task<IReadOnlyList<RenewalCandidate>> CandidatesAsync()
    {
        await using AcmeDbContext context = _database.NewContext();

        return await Store(context).RenewalCandidatesAsync(Now, TestContext.Current.CancellationToken);
    }

    private async Task<int> CountAsync(RenewalNotice notice)
    {
        await using AcmeDbContext context = _database.NewContext();

        return await context.IssuanceRecords.CountAsync(
            record => record.RenewalNotice == notice && record.Id.CompareTo(RecordId(Due)) < 0,
            TestContext.Current.CancellationToken);
    }

    /// <summary>How often SQL Server has escalated locks on the Issuance Records to the table, over all its indexes.</summary>
    private async Task<long> EscalationsAsync()
    {
        await using AcmeDbContext context = _database.NewContext();

        return await context.Database
            .SqlQueryRaw<long>(
                """
                SELECT COALESCE(SUM(index_lock_promotion_count), 0) AS Value
                FROM sys.dm_db_index_operational_stats(DB_ID(), OBJECT_ID('IssuanceRecords'), NULL, NULL)
                """)
            .SingleAsync(TestContext.Current.CancellationToken);
    }

    /// <summary>
    /// Runs one batch inside a transaction of the test's own and reads the locks the session holds
    /// before rolling back: none on a whole table, and too few on its rows and pages for the engine
    /// to take one.
    /// </summary>
    private async Task AssertBatchLocksNoTableAsync(Func<AcmeDbContext, Task<int>> batch, int batchSize)
    {
        await using AcmeDbContext context = _database.NewContext(_sent);
        await using IDbContextTransaction transaction = await context.Database.BeginTransactionAsync(TestContext.Current.CancellationToken);

        int changed = await batch(context);
        List<string> tablesLocked = await context.Database
            .SqlQueryRaw<string>(
                """
                SELECT OBJECT_NAME(resource_associated_entity_id) + ' ' + request_mode AS Value
                FROM sys.dm_tran_locks
                WHERE request_session_id = @@SPID
                    AND resource_type = 'OBJECT'
                    AND request_mode IN ('S', 'U', 'X', 'SIX')
                """)
            .ToListAsync(TestContext.Current.CancellationToken);
        List<string> crowded = await context.Database
            .SqlQueryRaw<string>(
                """
                SELECT OBJECT_NAME(p.object_id) + ' rows ' + CONVERT(varchar(10), COUNT(*)) AS Value
                FROM sys.dm_tran_locks AS l
                JOIN sys.partitions AS p ON p.hobt_id = l.resource_associated_entity_id
                WHERE l.request_session_id = @@SPID AND l.resource_type IN ('KEY', 'RID')
                GROUP BY p.object_id
                HAVING COUNT(*) >= 5000
                UNION ALL
                SELECT OBJECT_NAME(p.object_id) + ' index ' + CONVERT(varchar(10), p.index_id) + ' ' + CONVERT(varchar(10), COUNT(*))
                FROM sys.dm_tran_locks AS l
                JOIN sys.partitions AS p ON p.hobt_id = l.resource_associated_entity_id
                WHERE l.request_session_id = @@SPID AND l.resource_type IN ('KEY', 'RID', 'PAGE')
                GROUP BY p.object_id, p.index_id
                HAVING COUNT(*) >= 5000
                """)
            .ToListAsync(TestContext.Current.CancellationToken);
        await transaction.RollbackAsync(TestContext.Current.CancellationToken);

        Assert.Equal(batchSize, changed);
        Assert.Empty(tablesLocked);
        Assert.Empty(crowded);
    }

    /// <summary>
    /// <see cref="Due"/> records whose Renewal Window has opened, nothing written about them yet.
    /// With <paramref name="revokedOrRenewed"/>, every other one was revoked and the rest renewed
    /// for exactly their Identifier set by a later certificate, whose own window is still ahead,
    /// so that the settlement takes both of its ways.
    /// </summary>
    private async Task SeedAsync(bool revokedOrRenewed = true)
    {
        SkipUnlessSqlServer();
        await using AcmeDbContext context = _database.NewContext();
        DateTime issuedAt = Now.AddDays(-80);

        for (int index = 0; index < Due; index++)
        {
            IssuanceRecord record = NewRecord(index, issuedAt.AddSeconds(-index), set: index);

            if (revokedOrRenewed && index % 2 is 0)
            {
                record.Revoke(RevocationReason.Superseded, issuedAt);
            }
            else if (revokedOrRenewed)
            {
                context.IssuanceRecords.Add(NewRecord(Due + index, Now.AddDays(-1).AddSeconds(-index), set: index));
            }

            context.IssuanceRecords.Add(record);
        }

        await context.SaveChangesAsync(TestContext.Current.CancellationToken);
        await context.Database.ExecuteSqlRawAsync("UPDATE STATISTICS IssuanceRecords;", TestContext.Current.CancellationToken);
    }

    private static IssuanceRecord NewRecord(int index, DateTime issuedAtUtc, int set)
    {
        string id = RecordId(index);

        return new IssuanceRecord
        {
            Id = id,
            OrderId = "order-" + index,
            AccountId = "account-1",
            CertificationAuthorityName = "CONTOSO-ISSUING-CA",
            Identifiers = $"dns:host{set}.example.test",
            IdentifierSetHash = TestHashes.LowercaseHex("set-" + set),
            CertificateTemplateName = "AcmeWebServer",
            CertificateTemplateOid = "1.3.6.1.4.1.311.21.8.1000.1",
            TemplateRevision = 1,
            TemplateOverlapPeriod = TimeSpan.FromDays(30),
            RenewalWindowOpensAtUtc = issuedAtUtc.AddDays(60),
            KeyAlgorithmOid = "1.2.840.10045.2.1 on curve 1.2.840.10045.3.1.7",
            RsaKeySize = 0,
            RequestedExtendedKeyUsages = "",
            ProfileNamed = false,
            ConfigurationString = "ca.example.test\\CONTOSO-ISSUING-CA",
            RequestId = index,
            SerialNumber = "1A" + id,
            IssuerKeyIdentifier = TestHashes.UppercaseHex("issuer")[..40],
            CertificateThumbprint = TestHashes.UppercaseHex("certificate-" + index),
            CsrHash = TestHashes.LowercaseHex("csr-" + index),
            IssuedAtUtc = issuedAtUtc,
            NotAfterUtc = issuedAtUtc.AddDays(90),
        };
    }

    /// <summary>The text of every statement a context sent.</summary>
    private sealed class SentStatements : DbCommandInterceptor
    {
        public List<string> Texts { get; } = [];

        public override ValueTask<InterceptionResult<DbDataReader>> ReaderExecutingAsync(
            DbCommand command,
            CommandEventData eventData,
            InterceptionResult<DbDataReader> result,
            CancellationToken cancellationToken = default)
        {
            Texts.Add(command.CommandText);

            return base.ReaderExecutingAsync(command, eventData, result, cancellationToken);
        }

        public override ValueTask<InterceptionResult<int>> NonQueryExecutingAsync(
            DbCommand command,
            CommandEventData eventData,
            InterceptionResult<int> result,
            CancellationToken cancellationToken = default)
        {
            Texts.Add(command.CommandText);

            return base.NonQueryExecutingAsync(command, eventData, result, cancellationToken);
        }
    }
}
