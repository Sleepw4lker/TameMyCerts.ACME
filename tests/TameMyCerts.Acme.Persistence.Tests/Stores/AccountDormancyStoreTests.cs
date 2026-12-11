using System.Data.Common;
using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Diagnostics;
using TameMyCerts.Acme.Domain.Accounts;
using TameMyCerts.Acme.Domain.Issuance;
using TameMyCerts.Acme.Domain.Orders;
using TameMyCerts.Acme.Persistence.Stores;
using TameMyCerts.Acme.Tests;

namespace TameMyCerts.Acme.Persistence.Tests.Stores;

/// <summary>
/// When an Account was last seen, and which Accounts the retention sweep deletes as Dormant
/// Accounts (ADR 0021): batched, oldest first, and only those that hold nothing.
/// </summary>
public sealed class AccountDormancyStoreTests : IDisposable
{
    private static readonly TimeSpan s_dormancy = TimeSpan.FromDays(730);

    private readonly TestDatabase _database = new();

    public void Dispose() => _database.Dispose();

    private AccountStore Store(AcmeDbContext? context = null) =>
        new(context ?? _database.NewContext(), _database.Clock);

    private static Account Seen(string id, DateTime lastSeenAtUtc, AccountStatus status = AccountStatus.Valid) => new()
    {
        Id = id,
        Thumbprint = TestHashes.Base64Url("thumbprint-" + id),
        PublicKey = "{}",
        Status = status,
        CreatedAtUtc = lastSeenAtUtc.AddDays(-5),
        LastSeenAtUtc = lastSeenAtUtc,
    };

    private async Task SeedAsync(params Account[] accounts)
    {
        await using AcmeDbContext arrange = _database.NewContext();
        arrange.Accounts.AddRange(accounts);
        await arrange.SaveChangesAsync(TestContext.Current.CancellationToken);
    }

    private async Task<DateTime> LastSeenAsync(string id)
    {
        await using AcmeDbContext context = _database.NewContext();

        return await context.Accounts
            .Where(account => account.Id == id)
            .Select(account => account.LastSeenAtUtc)
            .SingleAsync(TestContext.Current.CancellationToken);
    }

    [Fact]
    public async Task A_verified_request_within_a_day_of_the_stored_time_writes_nothing()
    {
        DateTime start = _database.Clock.GetUtcNow().UtcDateTime;
        await SeedAsync(Seen("account-1", start));
        _database.Clock.Advance(Account.SeenGranularity);
        await using AcmeDbContext context = _database.NewContext();
        Account account = await context.Accounts.SingleAsync(TestContext.Current.CancellationToken);

        await Store(context).RecordSeenAsync(account, TestContext.Current.CancellationToken);

        Assert.Equal(start, await LastSeenAsync("account-1"));
    }

    [Fact]
    public async Task A_verified_request_more_than_a_day_later_writes_the_time_without_touching_the_concurrency_token()
    {
        DateTime start = _database.Clock.GetUtcNow().UtcDateTime;
        await SeedAsync(Seen("account-1", start));
        _database.Clock.Advance(Account.SeenGranularity + TimeSpan.FromSeconds(1));
        await using AcmeDbContext context = _database.NewContext();
        AccountStore store = Store(context);
        Account account = await context.Accounts.SingleAsync(TestContext.Current.CancellationToken);
        Guid version = account.Version;

        await store.RecordSeenAsync(account, TestContext.Current.CancellationToken);
        await store.SaveAsync(TestContext.Current.CancellationToken);

        await using AcmeDbContext check = _database.NewContext();
        Account stored = await check.Accounts.SingleAsync(TestContext.Current.CancellationToken);
        Assert.Equal(_database.Clock.GetUtcNow().UtcDateTime, stored.LastSeenAtUtc);
        Assert.Equal(version, stored.Version);
        Assert.Equal(EntityState.Unchanged, context.Entry(account).State);
    }

    [Fact]
    public async Task A_concurrent_writer_that_recorded_a_later_time_is_not_overwritten()
    {
        await SeedAsync(Seen("account-1", _database.Clock.GetUtcNow().UtcDateTime));
        _database.Clock.Advance(TimeSpan.FromDays(3));
        await using AcmeDbContext context = _database.NewContext();
        Account account = await context.Accounts.SingleAsync(TestContext.Current.CancellationToken);
        DateTime later = _database.Clock.GetUtcNow().UtcDateTime.AddHours(1);
        await using (AcmeDbContext other = _database.NewContext())
        {
            await other.Accounts.ExecuteUpdateAsync(
                setters => setters.SetProperty(stored => stored.LastSeenAtUtc, later),
                TestContext.Current.CancellationToken);
        }

        await Store(context).RecordSeenAsync(account, TestContext.Current.CancellationToken);

        Assert.Equal(later, await LastSeenAsync("account-1"));
    }

    private async Task SeedDormancyAsync()
    {
        DateTime now = _database.Clock.GetUtcNow().UtcDateTime;
        DateTime due = now - s_dormancy;

        await using AcmeDbContext arrange = _database.NewContext();
        arrange.Accounts.AddRange(
            Seen("oldest", due.AddDays(-3)),
            Seen("middle", due.AddDays(-2)),
            Seen("deactivated", due.AddDays(-1), AccountStatus.Deactivated),
            Seen("seen-just-within", due),
            Seen("has-order", due.AddDays(-30)),
            Seen("has-record", due.AddDays(-30)),
            Seen("has-authorization", due.AddHours(-36)));
        arrange.Authorizations.Add(new Authorization
        {
            CreatedAtUtc = now.AddDays(-700) - Authorization.PendingLifetime,
            Id = "authorization-1",
            AccountId = "has-authorization",
            IdentifierType = IdentifierType.Dns,
            IdentifierValue = "www.example.test",
            ExpiresAtUtc = now.AddDays(-700),
        });
        arrange.Orders.Add(new Order
        {
            Id = "order-1",
            AccountId = "has-order",
            IdentifierSetHash = TestHashes.LowercaseHex("hash"),
            Status = OrderStatus.Invalid,
            CreatedAtUtc = now,
            ExpiresAtUtc = now,
        });
        arrange.IssuanceRecords.Add(new IssuanceRecord
        {
            Id = "record-1",
            OrderId = "order-2",
            AccountId = "has-record",
            CertificationAuthorityName = "CONTOSO-ISSUING-CA",
            Identifiers = "dns:www.example.test",
            IdentifierSetHash = TestHashes.LowercaseHex("set-record"),
            CertificateTemplateName = "AcmeWebServer",
            CertificateTemplateOid = "1.3.6.1.4.1.311.21.8.1000.1",
            TemplateRevision = 1,
            TemplateOverlapPeriod = TimeSpan.FromDays(42),
            RenewalWindowOpensAtUtc = now.AddYears(1).AddDays(-42),
            KeyAlgorithmOid = "1.2.840.10045.2.1 on curve 1.2.840.10045.3.1.7",
            RsaKeySize = 0,
            RequestedExtendedKeyUsages = "",
            ProfileNamed = false,
            ConfigurationString = "ca.example.test\\CONTOSO-ISSUING-CA",
            RequestId = 4711,
            SerialNumber = "1A01",
            CertificateThumbprint = TestHashes.UppercaseHex("thumbprint-record"),
            CsrHash = TestHashes.LowercaseHex("csr-record"),
            IssuedAtUtc = now,
            NotAfterUtc = now.AddYears(1),
        });
        await arrange.SaveChangesAsync(TestContext.Current.CancellationToken);
    }

    private async Task<IReadOnlyList<string>> RemainingAsync()
    {
        await using AcmeDbContext context = _database.NewContext();

        return await context.Accounts
            .OrderBy(account => account.Id)
            .Select(account => account.Id)
            .ToListAsync(TestContext.Current.CancellationToken);
    }

    [Fact]
    public async Task The_sweep_deletes_only_Accounts_that_hold_nothing_and_were_not_seen_for_the_dormancy_period_oldest_first_in_batches()
    {
        // Each condition on its own keeps an Account: an Order, an Issuance Record, and a last-seen
        // time exactly the dormancy period ago. A deactivated Account is judged alike. The
        // Authorizations of a deleted Account go with it.
        await SeedDormancyAsync();

        IReadOnlyList<DeletedDormantAccount> first = await Store().DeleteDormantAsync(s_dormancy, limit: 2, TestContext.Current.CancellationToken);
        IReadOnlyList<DeletedDormantAccount> second = await Store().DeleteDormantAsync(s_dormancy, limit: 2, TestContext.Current.CancellationToken);
        IReadOnlyList<DeletedDormantAccount> third = await Store().DeleteDormantAsync(s_dormancy, limit: 2, TestContext.Current.CancellationToken);

        Assert.Equal(["oldest", "middle"], first.Select(account => account.Id));
        Assert.Equal(["has-authorization", "deactivated"], second.Select(account => account.Id));
        Assert.Empty(third);
        Assert.Equal(["has-order", "has-record", "seen-just-within"], await RemainingAsync());
        await using AcmeDbContext context = _database.NewContext();
        Assert.Empty(await context.Authorizations.ToListAsync(TestContext.Current.CancellationToken));
    }

    [Fact]
    public async Task What_the_sweep_reports_is_the_identity_and_the_times()
    {
        await SeedDormancyAsync();
        DateTime due = _database.Clock.GetUtcNow().UtcDateTime - s_dormancy;

        DeletedDormantAccount oldest = Assert.Single(
            await Store().DeleteDormantAsync(s_dormancy, limit: 1, TestContext.Current.CancellationToken));

        Assert.Equal(new DeletedDormantAccount("oldest", TestHashes.Base64Url("thumbprint-oldest"), due.AddDays(-8), due.AddDays(-3)), oldest);
    }

    [Fact]
    public async Task A_dormancy_period_longer_than_the_calendar_deletes_nothing()
    {
        await SeedDormancyAsync();

        IReadOnlyList<DeletedDormantAccount> deleted = await Store().DeleteDormantAsync(TimeSpan.MaxValue, limit: 10, TestContext.Current.CancellationToken);

        Assert.Empty(deleted);
        Assert.Equal(7, (await RemainingAsync()).Count);
    }

    [Fact]
    public async Task The_query_and_the_rule_in_the_domain_agree_on_every_Account()
    {
        await SeedDormancyAsync();
        DateTime now = _database.Clock.GetUtcNow().UtcDateTime;
        string[] withOrder = ["has-order"];
        string[] withRecord = ["has-record"];
        string[] expected;
        await using (AcmeDbContext context = _database.NewContext())
        {
            expected =
            [
                .. (await context.Accounts.ToListAsync(TestContext.Current.CancellationToken))
                    .Where(account => account.IsDormant(withRecord.Contains(account.Id), withOrder.Contains(account.Id), now, s_dormancy))
                    .Select(account => account.Id),
            ];
        }

        IReadOnlyList<DeletedDormantAccount> deleted = await Store().DeleteDormantAsync(s_dormancy, limit: 100, TestContext.Current.CancellationToken);

        Assert.Equal(expected.Order(), deleted.Select(account => account.Id).Order());
    }

    [Fact]
    public async Task Two_sweeps_at_once_report_each_Account_once_as_deleted_by_the_sweep_that_deleted_it()
    {
        // Two nodes read the same candidates, and the second deletes them all while the first is
        // between its read and its own delete. Each deletion is one Audit Event, so the first must
        // report none of the Accounts it found gone: only the delete that removed one reports it.
        await SeedDormancyAsync();
        IReadOnlyList<DeletedDormantAccount> second = [];
        BeforeSecondStatement interleave = new(async () =>
            second = await Store().DeleteDormantAsync(s_dormancy, limit: 10, TestContext.Current.CancellationToken));

        IReadOnlyList<DeletedDormantAccount> first = await Store(_database.NewContext(interleave))
            .DeleteDormantAsync(s_dormancy, limit: 10, TestContext.Current.CancellationToken);

        Assert.True(interleave.Ran);
        Assert.Empty(first);
        Assert.Equal(["deactivated", "has-authorization", "middle", "oldest"], second.Select(account => account.Id).Order());
        Assert.Equal(["has-order", "has-record", "seen-just-within"], await RemainingAsync());
    }

    /// <summary>Runs another sweep once, after the store's first statement and before its second.</summary>
    private sealed class BeforeSecondStatement(Func<Task> other) : DbCommandInterceptor
    {
        private int _statements;

        public bool Ran { get; private set; }

        public override async ValueTask<InterceptionResult<DbDataReader>> ReaderExecutingAsync(
            DbCommand command,
            CommandEventData eventData,
            InterceptionResult<DbDataReader> result,
            CancellationToken cancellationToken = default)
        {
            await InterleaveAsync();

            return await base.ReaderExecutingAsync(command, eventData, result, cancellationToken);
        }

        public override async ValueTask<InterceptionResult<int>> NonQueryExecutingAsync(
            DbCommand command,
            CommandEventData eventData,
            InterceptionResult<int> result,
            CancellationToken cancellationToken = default)
        {
            await InterleaveAsync();

            return await base.NonQueryExecutingAsync(command, eventData, result, cancellationToken);
        }

        private async Task InterleaveAsync()
        {
            if (++_statements is 2)
            {
                await other();
                Ran = true;
            }
        }
    }
}
