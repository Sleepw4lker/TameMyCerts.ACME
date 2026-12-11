using System.Text.Json;
using Microsoft.EntityFrameworkCore;
using TameMyCerts.Acme.Domain.Accounts;
using TameMyCerts.Acme.Persistence.Stores;

namespace TameMyCerts.Acme.Persistence.Tests.Stores;

/// <summary>
/// The Account Key History: a row when an Account is registered and one at every key change,
/// gone only with the Account itself. Every store here is a fresh context, the way every request is.
/// </summary>
public sealed class AccountKeyHistoryStoreTests : IDisposable
{
    // RFC 7638 §3.1.
    private const string ExampleJwk =
        """{"kty":"RSA","e":"AQAB","n":"0vx7agoebGcQSuuPiLJXZptN9nndrQmbXEps2aiAFbWhM78LhWx4cbbfAAtVT86zwu1RK7aPFFxuhDR1L6tSoc_BJECPebWKRXjBZCiFV4n3oknjhMstn64tZ_2W-5JsGY4Hc5n9yBXArwl93lqt7_RN5w6Cf0h4QyQ5v-65YGjQR0_FDW2QvzqY368QQMicAtaSqzs8KJZgnYb9c7d0zgdAZHzu6qMQvRL5hajrn1n91CbOpbISD08qNLyrdkt-bFTWhAI4vMQFh6WeZu0fM4lFd2NcRwr3XPksINHaQ-G_xBniIqbw0Ls1jF44-csFCur-kEgU8awapJzKnqDKgw"}""";

    // RFC 7517 appendix A.1, the EC key.
    private const string AnotherJwk =
        """{"kty":"EC","crv":"P-256","x":"MKBCTNIcKUSDii11ySs3526iDZ8AiTo7Tu6KPAqv7D4","y":"4Etl6SRW2YiLUrN5vfvVHuhp7x8PxltmWWlbbM4IFyM"}""";

    private readonly TestDatabase _database = new();

    public void Dispose() => _database.Dispose();

    private static AccountKey Key(string jwk)
    {
        using var document = JsonDocument.Parse(jwk);

        return AccountKey.Parse(document.RootElement).Key!;
    }

    private AccountStore Accounts(AcmeDbContext? context = null) =>
        new(context ?? _database.NewContext(), _database.Clock);

    private async Task<IReadOnlyList<AccountKeyHistoryEntry>> HistoryAsync(string accountId)
    {
        await using AcmeDbContext context = _database.NewContext();

        return await context.AccountKeyHistory
            .Where(entry => entry.AccountId == accountId)
            .OrderBy(entry => entry.EffectiveAtUtc)
            .ThenBy(entry => entry.Id)
            .ToListAsync(TestContext.Current.CancellationToken);
    }

    private async Task<IReadOnlyList<string>> DistinctThumbprintsAsync(string accountId)
    {
        await using AcmeDbContext context = _database.NewContext();

        return await new AccountKeyHistoryStore(context).DistinctThumbprintsAsync(accountId, TestContext.Current.CancellationToken);
    }

    private async Task ChangeKeyAsync(string accountId, AccountKey newKey)
    {
        await using AcmeDbContext context = _database.NewContext();
        AccountStore store = Accounts(context);
        Account account = (await store.FindByIdAsync(accountId, TestContext.Current.CancellationToken))!;

        Assert.True(await store.TryChangeKeyAsync(account, newKey, TestContext.Current.CancellationToken));
    }

    [Fact]
    public async Task Registering_an_Account_writes_its_first_key_with_the_moment_it_took_effect()
    {
        AccountKey key = Key(ExampleJwk);

        Account account = (await Accounts().CreateAsync(key, false, TestContext.Current.CancellationToken)).Account;

        AccountKeyHistoryEntry entry = Assert.Single(await HistoryAsync(account.Id));
        Assert.Equal(account.Id, entry.AccountId);
        Assert.Equal(key.Thumbprint, entry.Thumbprint);
        Assert.Equal(_database.Clock.GetUtcNow().UtcDateTime, entry.EffectiveAtUtc);
    }

    [Fact]
    public async Task Two_registrations_of_one_key_at_once_leave_one_row()
    {
        AccountKey key = Key(ExampleJwk);

        Account winner = (await Accounts().CreateAsync(key, false, TestContext.Current.CancellationToken)).Account;
        await Accounts().CreateAsync(key, false, TestContext.Current.CancellationToken);

        Assert.Single(await HistoryAsync(winner.Id));
        Assert.Single(await _database.NewContext().AccountKeyHistory.ToListAsync(TestContext.Current.CancellationToken));
    }

    [Fact]
    public async Task A_key_change_appends_a_row_and_keeps_the_earlier_ones_oldest_first()
    {
        AccountKey first = Key(ExampleJwk);
        AccountKey second = Key(AnotherJwk);
        Account account = (await Accounts().CreateAsync(first, false, TestContext.Current.CancellationToken)).Account;
        DateTime registered = _database.Clock.GetUtcNow().UtcDateTime;
        _database.Clock.Advance(TimeSpan.FromHours(3));

        await ChangeKeyAsync(account.Id, second);

        IReadOnlyList<AccountKeyHistoryEntry> history = await HistoryAsync(account.Id);
        Assert.Equal([first.Thumbprint, second.Thumbprint], history.Select(entry => entry.Thumbprint));
        Assert.Equal(
            [registered, _database.Clock.GetUtcNow().UtcDateTime],
            history.Select(entry => entry.EffectiveAtUtc));
    }

    [Fact]
    public async Task An_Account_that_returns_to_an_earlier_key_has_that_key_in_its_history_twice()
    {
        AccountKey first = Key(ExampleJwk);
        Account account = (await Accounts().CreateAsync(first, false, TestContext.Current.CancellationToken)).Account;
        _database.Clock.Advance(TimeSpan.FromHours(1));
        await ChangeKeyAsync(account.Id, Key(AnotherJwk));
        _database.Clock.Advance(TimeSpan.FromHours(1));

        await ChangeKeyAsync(account.Id, first);

        IReadOnlyList<AccountKeyHistoryEntry> history = await HistoryAsync(account.Id);
        Assert.Equal(3, history.Count);
        Assert.Equal(first.Thumbprint, history[^1].Thumbprint);
    }

    [Fact]
    public async Task The_distinct_thumbprints_name_each_key_once_however_often_the_Account_returned_to_it()
    {
        AccountKey first = Key(ExampleJwk);
        AccountKey second = Key(AnotherJwk);
        Account account = (await Accounts().CreateAsync(first, false, TestContext.Current.CancellationToken)).Account;
        await ChangeKeyAsync(account.Id, second);
        await ChangeKeyAsync(account.Id, first);
        await ChangeKeyAsync(account.Id, second);

        IReadOnlyList<string> thumbprints = await DistinctThumbprintsAsync(account.Id);

        Assert.Equal(4, (await HistoryAsync(account.Id)).Count);
        Assert.Equal(
            new[] { first.Thumbprint, second.Thumbprint }.Order(StringComparer.Ordinal),
            thumbprints.Order(StringComparer.Ordinal));
    }

    [Fact]
    public async Task An_identifier_that_names_no_Account_has_no_thumbprints()
    {
        await Accounts().CreateAsync(Key(ExampleJwk), false, TestContext.Current.CancellationToken);

        Assert.Empty(await DistinctThumbprintsAsync("no-such-account"));
    }

    [Fact]
    public async Task A_key_change_that_loses_to_a_registration_of_the_new_key_writes_no_row()
    {
        AccountKey first = Key(ExampleJwk);
        AccountKey second = Key(AnotherJwk);
        Account created = (await Accounts().CreateAsync(first, false, TestContext.Current.CancellationToken)).Account;

        await using AcmeDbContext context = _database.NewContext();
        AccountStore store = Accounts(context);
        Account account = (await store.FindByIdAsync(created.Id, TestContext.Current.CancellationToken))!;
        await Accounts().CreateAsync(second, false, TestContext.Current.CancellationToken);

        Assert.False(await store.TryChangeKeyAsync(account, second, TestContext.Current.CancellationToken));

        Assert.Equal([first.Thumbprint], (await HistoryAsync(created.Id)).Select(entry => entry.Thumbprint));
        Assert.DoesNotContain(
            context.ChangeTracker.Entries<AccountKeyHistoryEntry>(),
            entry => entry.State is EntityState.Added);
    }

    [Fact]
    public async Task A_key_change_that_loses_to_another_change_of_the_Account_writes_no_row()
    {
        AccountKey first = Key(ExampleJwk);
        Account created = (await Accounts().CreateAsync(first, false, TestContext.Current.CancellationToken)).Account;

        await using AcmeDbContext context = _database.NewContext();
        AccountStore store = Accounts(context);
        Account account = (await store.FindByIdAsync(created.Id, TestContext.Current.CancellationToken))!;
        await using AcmeDbContext otherContext = _database.NewContext();
        AccountStore otherStore = Accounts(otherContext);
        Account theirs = (await otherStore.FindByIdAsync(created.Id, TestContext.Current.CancellationToken))!;
        theirs.LastSeenAtUtc = theirs.LastSeenAtUtc.AddHours(1);
        await otherStore.SaveAsync(TestContext.Current.CancellationToken);

        Assert.False(await store.TryChangeKeyAsync(account, Key(AnotherJwk), TestContext.Current.CancellationToken));

        Assert.Equal([first.Thumbprint], (await HistoryAsync(created.Id)).Select(entry => entry.Thumbprint));
    }

    [Fact]
    public async Task A_key_change_that_fails_for_another_reason_writes_no_row()
    {
        AccountKey first = Key(ExampleJwk);
        Account created = (await Accounts().CreateAsync(first, false, TestContext.Current.CancellationToken)).Account;

        await using AcmeDbContext context = _database.NewContext();
        AccountStore store = Accounts(context);
        Account account = (await store.FindByIdAsync(created.Id, TestContext.Current.CancellationToken))!;
        await TestDatabase.RefuseWritesAsync(context, "Accounts", "UPDATE", "disk full", TestContext.Current.CancellationToken);

        await Assert.ThrowsAsync<DbUpdateException>(() =>
            store.TryChangeKeyAsync(account, Key(AnotherJwk), TestContext.Current.CancellationToken));

        Assert.Equal([first.Thumbprint], (await HistoryAsync(created.Id)).Select(entry => entry.Thumbprint));
    }

    [Fact]
    public async Task Deactivating_an_Account_leaves_its_history_in_place()
    {
        Account created = (await Accounts().CreateAsync(Key(ExampleJwk), false, TestContext.Current.CancellationToken)).Account;
        await ChangeKeyAsync(created.Id, Key(AnotherJwk));

        await using AcmeDbContext context = _database.NewContext();
        AccountStore store = Accounts(context);
        Account account = (await store.FindByIdAsync(created.Id, TestContext.Current.CancellationToken))!;
        account.Deactivate();
        Assert.True(await store.TrySaveAsync(TestContext.Current.CancellationToken));

        Assert.Equal(2, (await HistoryAsync(created.Id)).Count);
    }

    [Fact]
    public async Task The_retention_sweep_removes_the_history_with_the_Dormant_Account_and_only_its_own()
    {
        Account dormant = (await Accounts().CreateAsync(Key(ExampleJwk), false, TestContext.Current.CancellationToken)).Account;
        await ChangeKeyAsync(dormant.Id, Key(AnotherJwk));
        var dormancy = TimeSpan.FromDays(730);
        _database.Clock.Advance(dormancy + TimeSpan.FromDays(1));
        Account kept = (await Accounts().CreateAsync(
            Key("""{"kty":"EC","crv":"P-256","x":"f83OJ3D2xF1Bg8vub9tLe1gHMzV76e8Tus9uPHvRVEU","y":"x_FEzRu9m36HLN_tue659LNpXW6pCyStikYjKIWI5a0"}"""),
            false,
            TestContext.Current.CancellationToken)).Account;

        IReadOnlyList<DeletedDormantAccount> deleted =
            await Accounts().DeleteDormantAsync(dormancy, 10, TestContext.Current.CancellationToken);

        Assert.Equal([dormant.Id], deleted.Select(account => account.Id));
        Assert.Empty(await HistoryAsync(dormant.Id));
        Assert.Single(await HistoryAsync(kept.Id));
    }
}
