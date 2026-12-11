using System.Data.Common;
using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Diagnostics;
using Microsoft.EntityFrameworkCore.Storage;
using TameMyCerts.Acme.Domain.Accounts;
using TameMyCerts.Acme.Domain.Issuance;
using TameMyCerts.Acme.Domain.Orders;
using TameMyCerts.Acme.Persistence.Stores;
using TameMyCerts.Acme.Tests;

namespace TameMyCerts.Acme.Persistence.Tests.Stores;

/// <summary>
/// One batch of the retention sweep at its real size, on a table with more due than a batch takes,
/// never locks a whole table on SQL Server: the batch is a range delete, read off the index its
/// rows are due by, and small enough that its row locks, one per row in every index of the table
/// and of the tables the delete cascades to, stay well below the 5,000 at which the engine
/// escalates to a table lock (ADR 0021). A table lock would queue every ACME request writing to
/// that table behind the sweep. The locks are read from <c>sys.dm_tran_locks</c> inside the
/// batch's transaction, before it commits, on the server the SQL Server tier provides.
/// </summary>
public sealed class RetentionBatchLockTests : IDisposable
{
    private const int Due = 1200;

    private static readonly string[] s_challengeTypes = ["http-01", "dns-01", "tls-alpn-01", "dns-persist-01"];

    private readonly TestDatabase _database = new();
    private readonly SentStatements _sent = new();

    public void Dispose() => _database.Dispose();

    private DateTime Now => _database.Clock.GetUtcNow().UtcDateTime;

    [Fact]
    public async Task A_nonce_batch_is_a_range_delete_that_locks_no_table()
    {
        SkipUnlessSqlServer();
        await using (AcmeDbContext arrange = _database.NewContext())
        {
            // Many more rows than a batch, most of them live, as on a busy server with a backlog.
            await arrange.Database.ExecuteSqlRawAsync(
                """
                INSERT INTO Nonces (Value, ExpiresAtUtc)
                SELECT TOP (200000)
                    LOWER(REPLACE(CONVERT(varchar(36), NEWID()), '-', '')),
                    DATEADD(second, 100000 - ROW_NUMBER() OVER (ORDER BY (SELECT NULL)), {0})
                FROM sys.all_objects AS a CROSS JOIN sys.all_objects AS b
                """,
                [Now],
                TestContext.Current.CancellationToken);
        }

        await AssertBatchLocksNoTableAsync(
            context => new NonceStore(context, _database.Clock).DeleteExpiredAsync(Now, NonceStore.RetentionBatchSize, TestContext.Current.CancellationToken),
            NonceStore.RetentionBatchSize);
    }

    [Fact]
    public async Task An_expired_Order_batch_is_a_range_delete_that_locks_no_table()
    {
        SkipUnlessSqlServer();
        DateTime cutoff = Now - Order.RetentionAfterExpiry;
        await SeedOrdersAsync(index => NewOrder(index, OrderStatus.Valid, cutoff.AddMinutes(-index) - Order.Lifetime, failedAt: null, Held(index, expiresAt: cutoff.AddDays(-1))));

        await AssertBatchLocksNoTableAsync(
            context => new OrderStore(context, _database.Options()).DeleteExpiredBeforeAsync(cutoff, OrderStore.RetentionBatchSize, TestContext.Current.CancellationToken),
            OrderStore.RetentionBatchSize);
    }

    [Fact]
    public async Task A_failed_Order_batch_is_a_range_delete_that_locks_no_table()
    {
        SkipUnlessSqlServer();
        DateTime cutoff = Now - Order.RetentionAfterInvalid;
        await SeedOrdersAsync(index => NewOrder(index, OrderStatus.Invalid, Now.AddDays(-2), failedAt: cutoff.AddMinutes(-index), Held(index, expiresAt: Now.AddDays(3))));

        await AssertBatchLocksNoTableAsync(
            context => new OrderStore(context, _database.Options()).DeleteInvalidBeforeAsync(cutoff, OrderStore.RetentionBatchSize, TestContext.Current.CancellationToken),
            OrderStore.RetentionBatchSize);
    }

    [Fact]
    public async Task A_batch_of_Orders_invalid_through_an_Authorization_is_a_range_delete_that_locks_no_table()
    {
        SkipUnlessSqlServer();
        DateTime cutoff = Now - Order.RetentionAfterInvalid;
        await SeedOrdersAsync(index => NewOrder(index, OrderStatus.Pending, Now.AddDays(-2).AddMinutes(-index), failedAt: null, Held(index, expiresAt: cutoff.AddMinutes(-index))));

        await AssertBatchLocksNoTableAsync(
            context => new OrderStore(context, _database.Options()).DeleteInvalidBeforeAsync(cutoff, OrderStore.RetentionBatchSize, TestContext.Current.CancellationToken),
            OrderStore.RetentionBatchSize);
    }

    [Fact]
    public async Task An_Authorization_batch_with_its_Challenges_is_a_range_delete_that_locks_no_table()
    {
        SkipUnlessSqlServer();
        await using (AcmeDbContext arrange = _database.NewContext())
        {
            arrange.Accounts.Add(NewAccount());
            for (int index = 0; index < Due; index++)
            {
                arrange.Authorizations.Add(Held(index, expiresAt: Now.AddDays(-1).AddMinutes(-index)));
            }

            await arrange.SaveChangesAsync(TestContext.Current.CancellationToken);
        }

        await AssertBatchLocksNoTableAsync(
            context => new AuthorizationStore(context).DeleteExpiredUnreferencedAsync(Now, AuthorizationStore.RetentionBatchSize, TestContext.Current.CancellationToken),
            AuthorizationStore.RetentionBatchSize);
    }

    [Fact]
    public async Task An_Issuance_Record_batch_with_its_cached_chains_is_a_range_delete_that_locks_no_table()
    {
        SkipUnlessSqlServer();
        DateTime cutoff = Now - IssuanceRecord.RetentionAfterExpiry;
        await SeedRecordsAsync(index => cutoff.AddYears(-1).AddMinutes(-index));

        await AssertBatchLocksNoTableAsync(
            context => new IssuanceRecordStore(context, _database.Options()).DeleteExpiredBeforeAsync(cutoff, IssuanceRecordStore.RetentionBatchSize, TestContext.Current.CancellationToken),
            IssuanceRecordStore.RetentionBatchSize);
    }

    [Fact]
    public async Task A_cached_chain_batch_is_a_range_delete_that_locks_no_table()
    {
        SkipUnlessSqlServer();
        await SeedRecordsAsync(index => Now.AddDays(-30).AddMinutes(-index));

        await AssertBatchLocksNoTableAsync(
            context => new IssuanceRecordStore(context, _database.Options()).DeleteCachedChainsDueBeforeAsync(Now, IssuanceRecordStore.CachedChainBatchSize, TestContext.Current.CancellationToken),
            IssuanceRecordStore.CachedChainBatchSize);
    }

    private static void SkipUnlessSqlServer() =>
        Assert.SkipWhen(TestDatabaseConnection.SqlServer is null, "Set " + TestDatabaseConnection.SqlServerVariable + " to run against SQL Server.");

    /// <summary>
    /// Runs one batch inside a transaction of the test's own, reads the locks the session holds
    /// before rolling back: none on a whole table, and too few on its rows and pages for the engine
    /// to take one. Then checks the shape of every delete the store sent: a plain <c>DELETE</c>
    /// of the rows' own range, up to the age of the batch's last row, with no <c>TOP</c>, whose
    /// choice among rows tied at that age would be the plan's, and no subquery joining the batch
    /// back to the table by its identifier, which would scan that identifier's whole index.
    /// </summary>
    private async Task AssertBatchLocksNoTableAsync(Func<AcmeDbContext, Task<int>> batch, int batchSize)
    {
        await using AcmeDbContext context = _database.NewContext(_sent);
        await using IDbContextTransaction transaction = await context.Database.BeginTransactionAsync(TestContext.Current.CancellationToken);

        int deleted = await batch(context);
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

        // The engine escalates once a statement holds 5,000 locks on one index, its rows and its
        // pages; a batch is sized more tightly, at fewer than 5,000 row locks on a table, every
        // index of it together, those of the rows the delete cascades to included.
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

        Assert.Equal(batchSize, deleted);
        Assert.Empty(tablesLocked);
        Assert.Empty(crowded);
        List<string> deletes = [.. _sent.Texts.Where(text => text.StartsWith("DELETE", StringComparison.Ordinal))];
        Assert.NotEmpty(deletes);
        Assert.All(deletes, text =>
        {
            Assert.StartsWith("DELETE FROM ", text, StringComparison.Ordinal);
            Assert.DoesNotContain("TOP(", text, StringComparison.Ordinal);
            Assert.DoesNotContain(" IN (", text, StringComparison.Ordinal);
        });
    }

    private async Task SeedOrdersAsync(Func<int, Order> order)
    {
        await using AcmeDbContext arrange = _database.NewContext();
        arrange.Accounts.Add(NewAccount());
        for (int index = 0; index < Due; index++)
        {
            arrange.Orders.Add(order(index));
        }

        await arrange.SaveChangesAsync(TestContext.Current.CancellationToken);
    }

    private async Task SeedRecordsAsync(Func<int, DateTime> issuedAt)
    {
        IssuanceRecordStore store = new(_database.NewContext(), _database.Options());
        for (int index = 0; index < Due; index++)
        {
            string id = index.ToString("x32", System.Globalization.CultureInfo.InvariantCulture);
            DateTime issuedAtUtc = issuedAt(index);
            IssuanceRecord record = new()
            {
                Id = id,
                OrderId = "order-" + index,
                AccountId = "account-1",
                CertificationAuthorityName = "CONTOSO-ISSUING-CA",
                Identifiers = $"dns:host{index}.example.test",
                IdentifierSetHash = TestHashes.LowercaseHex("set-" + index),
                CertificateTemplateName = "AcmeWebServer",
                CertificateTemplateOid = "1.3.6.1.4.1.311.21.8.1000.1",
                TemplateRevision = 1,
                TemplateOverlapPeriod = TimeSpan.FromDays(42),
                RenewalWindowOpensAtUtc = issuedAtUtc.AddYears(1).AddDays(-42),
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
                NotAfterUtc = issuedAtUtc.AddYears(1),
            };
            store.Add(record);
            store.Add(CachedChain.Of(record, [0x30, 0x00], [ChainCertificate.Of([0x30, 0x01])], TimeSpan.FromDays(7)));
        }

        await store.SaveAsync(TestContext.Current.CancellationToken);
    }

    private Account NewAccount() => new()
    {
        Id = "account-1",
        Thumbprint = TestHashes.Base64Url("thumbprint-1"),
        PublicKey = "{}",
        CreatedAtUtc = Now,
        LastSeenAtUtc = Now,
    };

    private static Order NewOrder(int index, OrderStatus status, DateTime createdAt, DateTime? failedAt, Authorization held) => new()
    {
        Id = "order-" + index,
        AccountId = "account-1",
        IdentifierSetHash = TestHashes.LowercaseHex("set-" + index),
        Status = status,
        FailedAtUtc = failedAt,
        Authorizations = [held],
        CreatedAtUtc = createdAt,
        ExpiresAtUtc = createdAt + Order.Lifetime,
    };

    /// <summary>An Authorization with one Challenge of every type, as the ACME Server offers them.</summary>
    private static Authorization Held(int index, DateTime expiresAt)
    {
        string id = "a" + index.ToString("x8", System.Globalization.CultureInfo.InvariantCulture);
        DateTime createdAt = expiresAt - Authorization.PendingLifetime;

        return new Authorization
        {
            Id = id,
            AccountId = "account-1",
            IdentifierType = IdentifierType.Dns,
            IdentifierValue = $"host{index}.example.test",
            CreatedAtUtc = createdAt,
            ExpiresAtUtc = expiresAt,
            Challenges =
            [
                .. s_challengeTypes.Select((type, number) => new Challenge
                {
                    Id = id + "-" + number,
                    AuthorizationId = id,
                    Type = type,
                    Token = Challenge.NewToken(),
                    CreatedAtUtc = createdAt,
                }),
            ],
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
