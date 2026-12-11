using System.Text.Json;
using Microsoft.EntityFrameworkCore;
using TameMyCerts.Acme.Domain.Accounts;
using TameMyCerts.Acme.Persistence.Stores;

namespace TameMyCerts.Acme.Persistence.Tests.Stores;

/// <summary>
/// Accounts are keyed by thumbprint and every store here is a fresh context, the way every
/// request is — which is what makes two registrations of one key at once a real race.
/// </summary>
public sealed class AccountStoreTests : IDisposable
{
    // RFC 7638 §3.1.
    private const string ExampleJwk =
        """{"kty":"RSA","e":"AQAB","n":"0vx7agoebGcQSuuPiLJXZptN9nndrQmbXEps2aiAFbWhM78LhWx4cbbfAAtVT86zwu1RK7aPFFxuhDR1L6tSoc_BJECPebWKRXjBZCiFV4n3oknjhMstn64tZ_2W-5JsGY4Hc5n9yBXArwl93lqt7_RN5w6Cf0h4QyQ5v-65YGjQR0_FDW2QvzqY368QQMicAtaSqzs8KJZgnYb9c7d0zgdAZHzu6qMQvRL5hajrn1n91CbOpbISD08qNLyrdkt-bFTWhAI4vMQFh6WeZu0fM4lFd2NcRwr3XPksINHaQ-G_xBniIqbw0Ls1jF44-csFCur-kEgU8awapJzKnqDKgw"}""";

    private readonly TestDatabase _database = new();

    public void Dispose() => _database.Dispose();

    private static AccountKey ExampleKey()
    {
        using var document = JsonDocument.Parse(ExampleJwk);

        return AccountKey.Parse(document.RootElement).Key!;
    }

    private AccountStore Store(AcmeDbContext? context = null) =>
        new(context ?? _database.NewContext(), _database.Clock);

    [Fact]
    public async Task Registers_a_key_as_an_Account_found_by_thumbprint_and_by_identifier()
    {
        AccountKey key = ExampleKey();

        AccountCreation creation = await Store().CreateAsync(
            key,
            termsOfServiceAgreed: true,
            TestContext.Current.CancellationToken);
        Account created = creation.Account;

        Account? byThumbprint = await Store().FindByThumbprintAsync(key.Thumbprint, TestContext.Current.CancellationToken);
        Account? byId = await Store().FindByIdAsync(created.Id, TestContext.Current.CancellationToken);

        Assert.True(creation.Created);
        Assert.NotNull(byThumbprint);
        Assert.Equal(created.Id, byThumbprint.Id);
        Assert.NotNull(byId);
        Assert.Equal(key.CanonicalJwk, byId.PublicKey);
        Assert.True(byId.TermsOfServiceAgreed);
        Assert.Equal(AccountStatus.Valid, byId.Status);
        Assert.Equal(_database.Clock.GetUtcNow().UtcDateTime, byId.CreatedAtUtc);
    }

    [Fact]
    public async Task Two_registrations_of_one_key_at_once_yield_one_Account()
    {
        // Neither request saw the other's row when it looked, so both insert; the unique index
        // lets one through, and the loser is handed the winner's Account, told it did not create it.
        AccountKey key = ExampleKey();

        AccountCreation winner = await Store().CreateAsync(key, false, TestContext.Current.CancellationToken);
        AccountCreation loser = await Store().CreateAsync(key, false, TestContext.Current.CancellationToken);

        Assert.True(winner.Created);
        Assert.False(loser.Created);
        Assert.Equal(winner.Account.Id, loser.Account.Id);
        Assert.Single(await _database.NewContext().Accounts.ToListAsync(TestContext.Current.CancellationToken));
    }

    [Fact]
    public async Task A_failure_that_is_not_a_lost_race_is_reported_rather_than_swallowed()
    {
        await using AcmeDbContext context = _database.NewContext();
        await TestDatabase.RefuseWritesAsync(context, "Accounts", "INSERT", "disk full", TestContext.Current.CancellationToken);

        DbUpdateException failure = await Assert.ThrowsAsync<DbUpdateException>(() =>
            Store(context).CreateAsync(ExampleKey(), false, TestContext.Current.CancellationToken));

        Assert.Contains("disk full", failure.InnerException?.Message);
    }

    // RFC 7517 appendix A.1, the EC key: another key than the RSA one above.
    private const string AnotherJwk =
        """{"kty":"EC","crv":"P-256","x":"MKBCTNIcKUSDii11ySs3526iDZ8AiTo7Tu6KPAqv7D4","y":"4Etl6SRW2YiLUrN5vfvVHuhp7x8PxltmWWlbbM4IFyM"}""";

    private static AccountKey AnotherKey()
    {
        using var document = JsonDocument.Parse(AnotherJwk);

        return AccountKey.Parse(document.RootElement).Key!;
    }

    [Fact]
    public async Task Changes_the_key_an_Account_is_keeping_its_identifier()
    {
        AccountKey key = ExampleKey();
        AccountKey newKey = AnotherKey();
        Account created = (await Store().CreateAsync(key, true, TestContext.Current.CancellationToken)).Account;

        await using AcmeDbContext context = _database.NewContext();
        AccountStore store = Store(context);
        Account account = (await store.FindByIdAsync(created.Id, TestContext.Current.CancellationToken))!;
        bool changed = await store.TryChangeKeyAsync(account, newKey, TestContext.Current.CancellationToken);

        Account? byNewKey = await Store().FindByThumbprintAsync(newKey.Thumbprint, TestContext.Current.CancellationToken);

        Assert.True(changed);
        Assert.Null(await Store().FindByThumbprintAsync(key.Thumbprint, TestContext.Current.CancellationToken));
        Assert.NotNull(byNewKey);
        Assert.Equal(created.Id, byNewKey.Id);
        Assert.Equal(newKey.CanonicalJwk, byNewKey.PublicKey);
    }

    [Fact]
    public async Task A_key_change_that_loses_to_a_registration_of_the_new_key_leaves_the_Account_as_it_was()
    {
        AccountKey key = ExampleKey();
        AccountKey newKey = AnotherKey();
        Account created = (await Store().CreateAsync(key, false, TestContext.Current.CancellationToken)).Account;

        await using AcmeDbContext context = _database.NewContext();
        AccountStore store = Store(context);
        Account account = (await store.FindByIdAsync(created.Id, TestContext.Current.CancellationToken))!;
        Account other = (await Store().CreateAsync(newKey, false, TestContext.Current.CancellationToken)).Account;
        bool changed = await store.TryChangeKeyAsync(account, newKey, TestContext.Current.CancellationToken);

        Assert.False(changed);
        Assert.Equal(key.Thumbprint, account.Thumbprint);
        Assert.Equal(key.CanonicalJwk, account.PublicKey);
        Assert.Equal(other.Id, (await Store().FindByThumbprintAsync(newKey.Thumbprint, TestContext.Current.CancellationToken))!.Id);
    }

    [Fact]
    public async Task A_key_change_refused_for_a_reason_that_is_not_a_lost_race_is_reported_rather_than_swallowed()
    {
        Account created = (await Store().CreateAsync(ExampleKey(), false, TestContext.Current.CancellationToken)).Account;

        await using AcmeDbContext context = _database.NewContext();
        AccountStore store = Store(context);
        Account account = (await store.FindByIdAsync(created.Id, TestContext.Current.CancellationToken))!;
        await TestDatabase.RefuseWritesAsync(context, "Accounts", "UPDATE", "disk full", TestContext.Current.CancellationToken);

        DbUpdateException failure = await Assert.ThrowsAsync<DbUpdateException>(() =>
            store.TryChangeKeyAsync(account, AnotherKey(), TestContext.Current.CancellationToken));

        Assert.Contains("disk full", failure.InnerException?.Message);
    }

    [Fact]
    public async Task A_key_change_that_loses_to_another_change_of_the_Account_reloads_what_that_change_made_it()
    {
        AccountKey key = ExampleKey();
        Account created = (await Store().CreateAsync(key, false, TestContext.Current.CancellationToken)).Account;

        await using AcmeDbContext context = _database.NewContext();
        AccountStore store = Store(context);
        Account account = (await store.FindByIdAsync(created.Id, TestContext.Current.CancellationToken))!;
        await using AcmeDbContext otherContext = _database.NewContext();
        AccountStore otherStore = Store(otherContext);
        Account theirs = (await otherStore.FindByIdAsync(created.Id, TestContext.Current.CancellationToken))!;
        theirs.LastSeenAtUtc = theirs.LastSeenAtUtc.AddHours(1);
        await otherStore.SaveAsync(TestContext.Current.CancellationToken);
        bool changed = await store.TryChangeKeyAsync(account, AnotherKey(), TestContext.Current.CancellationToken);

        Assert.False(changed);
        Assert.Equal(key.Thumbprint, account.Thumbprint);
        Assert.Equal(theirs.LastSeenAtUtc, account.LastSeenAtUtc);
        Assert.Equal(theirs.Version, account.Version);
    }

    [Fact]
    public async Task A_save_that_loses_to_another_writer_reloads_every_changed_row_and_says_so()
    {
        AccountKey key = ExampleKey();
        Account created = (await Store().CreateAsync(key, false, TestContext.Current.CancellationToken)).Account;

        await using AcmeDbContext context = _database.NewContext();
        AccountStore store = Store(context);
        Account account = (await store.FindByIdAsync(created.Id, TestContext.Current.CancellationToken))!;
        await using AcmeDbContext otherContext = _database.NewContext();
        AccountStore otherStore = Store(otherContext);
        Account theirs = (await otherStore.FindByIdAsync(created.Id, TestContext.Current.CancellationToken))!;
        theirs.LastSeenAtUtc = theirs.LastSeenAtUtc.AddHours(1);
        await otherStore.SaveAsync(TestContext.Current.CancellationToken);
        account.Deactivate();
        bool saved = await store.TrySaveAsync(TestContext.Current.CancellationToken);

        Assert.False(saved);
        Assert.Equal(AccountStatus.Valid, account.Status);
        Assert.Equal(theirs.LastSeenAtUtc, account.LastSeenAtUtc);
        Assert.Equal(theirs.Version, account.Version);
        Assert.True(await store.TrySaveAsync(TestContext.Current.CancellationToken));
    }

    [Fact]
    public async Task Saves_a_change_to_an_Account()
    {
        AccountKey key = ExampleKey();
        Account created = (await Store().CreateAsync(key, false, TestContext.Current.CancellationToken)).Account;

        await using AcmeDbContext context = _database.NewContext();
        AccountStore store = Store(context);
        Account account = (await store.FindByIdAsync(created.Id, TestContext.Current.CancellationToken))!;
        account.LastSeenAtUtc = account.LastSeenAtUtc.AddHours(1);
        await store.SaveAsync(TestContext.Current.CancellationToken);

        Account? reloaded = await Store().FindByIdAsync(created.Id, TestContext.Current.CancellationToken);

        Assert.Equal(account.LastSeenAtUtc, reloaded!.LastSeenAtUtc);
    }

    [Fact]
    public async Task Deactivating_an_Account_is_stored()
    {
        AccountKey key = ExampleKey();
        Account created = (await Store().CreateAsync(key, false, TestContext.Current.CancellationToken)).Account;

        await using AcmeDbContext context = _database.NewContext();
        AccountStore store = Store(context);
        Account account = (await store.FindByIdAsync(created.Id, TestContext.Current.CancellationToken))!;
        account.Deactivate();
        await store.SaveAsync(TestContext.Current.CancellationToken);

        Account? reloaded = await Store().FindByIdAsync(created.Id, TestContext.Current.CancellationToken);

        Assert.Equal(AccountStatus.Deactivated, reloaded!.Status);
    }

    [Fact]
    public async Task An_Account_identifier_in_another_letter_case_finds_no_Account()
    {
        // Both providers compare identifiers ordinally: a kid or an Account URL in a letter case
        // other than the one issued names no Account, as RFC 3986 compares a path.
        Account created = (await Store().CreateAsync(ExampleKey(), termsOfServiceAgreed: true, TestContext.Current.CancellationToken)).Account;

        Assert.Null(await Store().FindByIdAsync(created.Id.ToUpperInvariant(), TestContext.Current.CancellationToken));
        Assert.NotNull(await Store().FindByIdAsync(created.Id, TestContext.Current.CancellationToken));
    }
}
