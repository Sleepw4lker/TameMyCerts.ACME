using System.Data.Common;
using System.Text.RegularExpressions;
using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Diagnostics;
using TameMyCerts.Acme.Domain.Accounts;
using TameMyCerts.Acme.Domain.Orders;
using TameMyCerts.Acme.Persistence.Stores;
using TameMyCerts.Acme.Tests;

namespace TameMyCerts.Acme.Persistence.Tests.Stores;

/// <summary>
/// The order in which saving a finalization's intent takes its rows (#1478). A request that reads
/// an Order with its Authorizations takes the Order's row before theirs; a save that took the
/// Authorizations first and then waited for the Order's row met such a read halfway, and on SQL
/// Server the two deadlocked. The intent therefore takes the Order's row first: every other
/// finalization of the same Order waits there, and one that finds it changed has lost and writes
/// nothing else.
/// </summary>
public sealed class FinalizationIntentTests : IDisposable
{
    private const string OrderId = "order-1";

    private readonly TestDatabase _database = new();

    public void Dispose() => _database.Dispose();

    private DateTime Now => _database.Clock.GetUtcNow().UtcDateTime;

    [Fact]
    public async Task The_intent_writes_the_Orders_row_before_the_Accounts_and_the_Authorizations()
    {
        await SeedAsync();
        SentStatements sent = new();
        await using AcmeDbContext context = _database.NewContext(sent);
        (Order order, Account account) = await LoadAsync(context);
        sent.Texts.Clear();
        order.BeginSubmission(TestHashes.LowercaseHex("csr"), "CONTOSO-ISSUING-CA", Now);

        bool saved = await new OrderStore(context, _database.Options()).TrySaveIntentAsync(order, account, TestContext.Current.CancellationToken);

        Assert.True(saved);
        List<string> writes = Writes(sent);
        Assert.Matches(Update("Orders"), writes[0]);
        Assert.Contains(writes, write => Update("Accounts").IsMatch(write));
        Assert.Contains(writes, write => Update("Authorizations").IsMatch(write));
        await using AcmeDbContext reader = _database.NewContext();
        Order stored = await reader.Orders.SingleAsync(TestContext.Current.CancellationToken);
        Assert.Equal(OrderStatus.Processing, stored.Status);
        Assert.Equal(order.Version, stored.Version);
    }

    [Fact]
    public async Task An_intent_that_finds_the_Order_changed_writes_nothing_to_the_Account_or_the_Authorizations_and_reloads_what_it_read()
    {
        // The other finalization saved its intent between this one's read and its save.
        await SeedAsync();
        SentStatements sent = new();
        await using AcmeDbContext winning = _database.NewContext();
        await using AcmeDbContext losing = _database.NewContext(sent);
        (Order won, Account winner) = await LoadAsync(winning);
        (Order lost, Account loser) = await LoadAsync(losing);
        won.BeginSubmission(TestHashes.LowercaseHex("csr-1"), "CONTOSO-ISSUING-CA", Now);
        Assert.True(await new OrderStore(winning, _database.Options()).TrySaveIntentAsync(won, winner, TestContext.Current.CancellationToken));
        sent.Texts.Clear();
        lost.BeginSubmission(TestHashes.LowercaseHex("csr-2"), "CONTOSO-ISSUING-CA", Now);

        bool saved = await new OrderStore(losing, _database.Options()).TrySaveIntentAsync(lost, loser, TestContext.Current.CancellationToken);

        Assert.False(saved);
        List<string> writes = Writes(sent);
        Assert.DoesNotContain(writes, write => Update("Accounts").IsMatch(write) || Update("Authorizations").IsMatch(write));
        Assert.Equal(won.Version, lost.Version);
        Assert.Equal(won.CsrHash, lost.CsrHash);
        Assert.All(losing.ChangeTracker.Entries(), entry => Assert.Equal(EntityState.Unchanged, entry.State));
    }

    [Fact]
    public async Task An_intent_that_finds_the_Account_changed_after_taking_the_Order_saves_nothing_and_reloads_what_it_read()
    {
        // The Account was deactivated between this finalization's read and its save: the Order's
        // row was still as read, but the save as a whole is lost, the Order's row included.
        await SeedAsync();
        await using AcmeDbContext context = _database.NewContext();
        (Order order, Account account) = await LoadAsync(context);
        Guid read = order.Version;

        await using (AcmeDbContext deactivating = _database.NewContext())
        {
            Account stored = await deactivating.Accounts.SingleAsync(TestContext.Current.CancellationToken);
            stored.Status = AccountStatus.Deactivated;
            await deactivating.SaveChangesAsync(TestContext.Current.CancellationToken);
        }

        order.BeginSubmission(TestHashes.LowercaseHex("csr"), "CONTOSO-ISSUING-CA", Now);

        bool saved = await new OrderStore(context, _database.Options()).TrySaveIntentAsync(order, account, TestContext.Current.CancellationToken);

        Assert.False(saved);
        Assert.Equal(AccountStatus.Deactivated, account.Status);
        Assert.Equal(OrderStatus.Pending, order.Status);
        await using AcmeDbContext reader = _database.NewContext();
        Order unchanged = await reader.Orders.SingleAsync(TestContext.Current.CancellationToken);
        Assert.Equal(OrderStatus.Pending, unchanged.Status);
        Assert.Null(unchanged.CsrHash);
        Assert.Equal(read, unchanged.Version);
    }

    private static Regex Update(string table) => new($@"UPDATE [\[""]{table}[\]""]", RegexOptions.None, TimeSpan.FromSeconds(1));

    /// <summary>Every statement that writes, split into one statement each where a batch carried several.</summary>
    private static List<string> Writes(SentStatements sent) =>
    [
        .. sent.Texts
            .SelectMany(text => text.Split(';', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries))
            .Where(statement => statement.Contains("UPDATE ", StringComparison.Ordinal)),
    ];

    private async Task SeedAsync()
    {
        await using AcmeDbContext arrange = _database.NewContext();
        arrange.Accounts.Add(new Account { Id = "account-1", Thumbprint = TestHashes.Base64Url("thumbprint-1"), PublicKey = "{}", CreatedAtUtc = Now, LastSeenAtUtc = Now });
        arrange.Orders.Add(new Order
        {
            Id = OrderId,
            AccountId = "account-1",
            IdentifierSetHash = TestHashes.LowercaseHex(OrderId),
            Status = OrderStatus.Pending,
            Authorizations =
            [
                new Authorization
                {
                    CreatedAtUtc = Now,
                    Id = "authorization-1",
                    AccountId = "account-1",
                    IdentifierType = IdentifierType.Dns,
                    IdentifierValue = "www.example.test",
                    Status = AuthorizationStatus.Valid,
                    ExpiresAtUtc = Now.AddDays(30),
                },
            ],
            CreatedAtUtc = Now,
            ExpiresAtUtc = Now.AddDays(7),
        });
        await arrange.SaveChangesAsync(TestContext.Current.CancellationToken);
    }

    private async Task<(Order Order, Account Account)> LoadAsync(AcmeDbContext context)
    {
        Order order = await new OrderStore(context, _database.Options()).FindByIdAsync(OrderId, TestContext.Current.CancellationToken)
            ?? throw new InvalidOperationException("The Order was not seeded.");
        Account account = await context.Accounts.SingleAsync(TestContext.Current.CancellationToken);

        return (order, account);
    }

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
