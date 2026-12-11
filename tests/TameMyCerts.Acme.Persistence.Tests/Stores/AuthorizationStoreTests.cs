using Microsoft.EntityFrameworkCore;
using TameMyCerts.Acme.Domain.Accounts;
using TameMyCerts.Acme.Domain.Orders;
using TameMyCerts.Acme.Persistence.Stores;
using TameMyCerts.Acme.Tests;

namespace TameMyCerts.Acme.Persistence.Tests.Stores;

/// <summary>
/// Authorizations as two writers see them: a client deactivating one while the Validation engine
/// settles it, each on a context of its own (ADR 0005).
/// </summary>
public sealed class AuthorizationStoreTests : IDisposable
{
    private const string AuthorizationId = "authorization-1";

    private readonly TestDatabase _database = new();

    public AuthorizationStoreTests()
    {
        using AcmeDbContext context = _database.NewContext();
        DateTime now = _database.Clock.GetUtcNow().UtcDateTime;
        context.Accounts.Add(new Account { Id = "account-1", Thumbprint = TestHashes.Base64Url("thumbprint-1"), PublicKey = "{}", CreatedAtUtc = now, LastSeenAtUtc = now });
        context.Authorizations.Add(new Authorization
        {
            CreatedAtUtc = now,
            Id = AuthorizationId,
            AccountId = "account-1",
            IdentifierType = IdentifierType.Dns,
            IdentifierValue = "www.example.test",
            ExpiresAtUtc = now + Authorization.PendingLifetime,
            Challenges =
            [
                new Challenge { CreatedAtUtc = now, Id = "challenge-1", AuthorizationId = AuthorizationId, Type = "http-01", Token = Challenge.NewToken() },
            ],
        });
        context.SaveChanges();
    }

    public void Dispose() => _database.Dispose();

    [Fact]
    public async Task A_save_that_loses_to_another_writer_reloads_the_Authorization_and_its_Challenges_to_what_that_writer_made_them()
    {
        // The Validation engine writes the Authorization and the Challenge it proved together; a
        // client's response is built from both, so the untouched Challenge is reloaded as well.
        await using AcmeDbContext context = _database.NewContext();
        AuthorizationStore store = new(context);
        Authorization mine = (await store.FindByIdAsync(AuthorizationId, TestContext.Current.CancellationToken))!;
        await using AcmeDbContext otherContext = _database.NewContext();
        AuthorizationStore otherStore = new(otherContext);
        Authorization theirs = (await otherStore.FindByIdAsync(AuthorizationId, TestContext.Current.CancellationToken))!;
        theirs.RecordAttempt(theirs.Challenges.Single(), null, _database.Clock.GetUtcNow().UtcDateTime, []);
        Assert.True(await otherStore.TrySaveAsync(TestContext.Current.CancellationToken));

        mine.Deactivate();
        bool saved = await store.TrySaveAsync(TestContext.Current.CancellationToken);

        Assert.False(saved);
        Assert.Equal(AuthorizationStatus.Valid, mine.Status);
        Assert.Equal(theirs.Version, mine.Version);
        Assert.Equal(ChallengeStatus.Valid, mine.Challenges.Single().Status);
    }

    [Fact]
    public async Task Lists_the_Accounts_pending_Authorizations_and_no_other()
    {
        DateTime now = _database.Clock.GetUtcNow().UtcDateTime;

        await using (AcmeDbContext arrange = _database.NewContext())
        {
            arrange.Authorizations.AddRange(
                new Authorization
                {
                    CreatedAtUtc = now,
                    Id = "valid",
                    AccountId = "account-1",
                    IdentifierType = IdentifierType.Dns,
                    IdentifierValue = "valid.example.test",
                    Status = AuthorizationStatus.Valid,
                    ExpiresAtUtc = now + Authorization.ValidLifetime,
                },
                new Authorization
                {
                    CreatedAtUtc = now,
                    Id = "expired",
                    AccountId = "account-1",
                    IdentifierType = IdentifierType.Dns,
                    IdentifierValue = "expired.example.test",
                    ExpiresAtUtc = now,
                });
            arrange.Accounts.Add(new Account { Id = "account-2", Thumbprint = TestHashes.Base64Url("thumbprint-2"), PublicKey = "{}", CreatedAtUtc = now, LastSeenAtUtc = now });
            arrange.Authorizations.Add(new Authorization
            {
                CreatedAtUtc = now,
                Id = "someone-elses",
                AccountId = "account-2",
                IdentifierType = IdentifierType.Dns,
                IdentifierValue = "www.example.test",
                ExpiresAtUtc = now + Authorization.PendingLifetime,
            });
            await arrange.SaveChangesAsync(TestContext.Current.CancellationToken);
        }

        await using AcmeDbContext context = _database.NewContext();
        IReadOnlyList<Authorization> pending = await new AuthorizationStore(context)
            .PendingForAccountAsync("account-1", now, TestContext.Current.CancellationToken);

        Assert.Equal([AuthorizationId], pending.Select(authorization => authorization.Id));
    }

    [Fact]
    public async Task The_sweep_deletes_expired_Authorizations_no_Order_holds_any_more_with_their_Challenges_oldest_first_in_batches()
    {
        // Retention derived from purpose (ADR 0021): once its reuse window has closed and the
        // last Order holding it is gone, nothing can reference an Authorization. One an Order
        // still holds stays, expired or not, since the Order's state is read from it.
        DateTime now = _database.Clock.GetUtcNow().UtcDateTime;

        await using (AcmeDbContext arrange = _database.NewContext())
        {
            Authorization expiredButHeld = Unreferenced("held", now.AddHours(-3), arrange);
            Unreferenced("oldest", now.AddDays(-9), arrange);
            Unreferenced("middle", now.AddDays(-8), arrange);
            Unreferenced("due", now, arrange);
            Unreferenced("live", now.AddSeconds(1), arrange);
            arrange.Orders.Add(new Order
            {
                Id = "order-1",
                AccountId = "account-1",
                IdentifierSetHash = TestHashes.LowercaseHex("hash"),
                CertificationAuthorityName = "CONTOSO-ISSUING-CA",
                CertificateTemplateName = "AcmeWebServer",
                CertificateTemplateOid = "1.3.6.1.4.1.311.21.8.1000.1",
                Authorizations = [expiredButHeld],
                CreatedAtUtc = now.AddHours(-5),
                ExpiresAtUtc = now.AddHours(-5) + Order.Lifetime,
            });
            await arrange.SaveChangesAsync(TestContext.Current.CancellationToken);
        }

        int firstBatch = await Store().DeleteExpiredUnreferencedAsync(now, limit: 2, TestContext.Current.CancellationToken);
        IReadOnlyList<string> afterFirst = await RemainingAsync();
        int secondBatch = await Store().DeleteExpiredUnreferencedAsync(now, limit: 2, TestContext.Current.CancellationToken);
        int nothingLeft = await Store().DeleteExpiredUnreferencedAsync(now, limit: 2, TestContext.Current.CancellationToken);

        Assert.Equal(2, firstBatch);
        Assert.Equal(["held", "due", "live", AuthorizationId], afterFirst);
        Assert.Equal(1, secondBatch);
        Assert.Equal(0, nothingLeft);
        Assert.Equal(["held", "live", AuthorizationId], await RemainingAsync());
        Assert.Equal(["challenge-held", "challenge-live", "challenge-1"], await RemainingChallengesAsync());
    }

    [Fact]
    public async Task An_Order_holding_several_expired_Authorizations_keeps_every_one_of_them()
    {
        DateTime now = _database.Clock.GetUtcNow().UtcDateTime;

        await using (AcmeDbContext arrange = _database.NewContext())
        {
            Authorization first = Unreferenced("first", now.AddDays(-2), arrange);
            Authorization second = Unreferenced("second", now.AddDays(-1), arrange);
            arrange.Orders.Add(new Order
            {
                Id = "order-1",
                AccountId = "account-1",
                IdentifierSetHash = TestHashes.LowercaseHex("hash"),
                CertificateTemplateName = "AcmeWebServer",
                CertificateTemplateOid = "1.3.6.1.4.1.311.21.8.1000.1",
                Authorizations = [first, second],
                CreatedAtUtc = now.AddDays(-2),
                ExpiresAtUtc = now.AddDays(-2) + Order.Lifetime,
            });

            // Another Order that holds neither: one Order holding an Authorization is enough.
            Authorization pending = await arrange.Authorizations.SingleAsync(authorization => authorization.Id == AuthorizationId, TestContext.Current.CancellationToken);
            arrange.Orders.Add(new Order
            {
                Id = "order-2",
                AccountId = "account-1",
                IdentifierSetHash = TestHashes.LowercaseHex("other"),
                CertificateTemplateName = "AcmeWebServer",
                CertificateTemplateOid = "1.3.6.1.4.1.311.21.8.1000.1",
                Authorizations = [pending],
                CreatedAtUtc = now,
                ExpiresAtUtc = now + Order.Lifetime,
            });
            await arrange.SaveChangesAsync(TestContext.Current.CancellationToken);
        }

        int deleted = await Store().DeleteExpiredUnreferencedAsync(now, limit: 10, TestContext.Current.CancellationToken);

        Assert.Equal(0, deleted);
        Assert.Equal(["first", "second", AuthorizationId], await RemainingAsync());
    }

    [Fact]
    public async Task A_valid_Authorization_counts_until_the_moment_it_expires_and_the_longest_lived_one_is_reused()
    {
        // The domain reads an Authorization as expired from its expiry on (Authorization.StatusAt),
        // so the one that ends now is neither valid nor reusable now.
        DateTime now = _database.Clock.GetUtcNow().UtcDateTime;

        await using (AcmeDbContext arrange = _database.NewContext())
        {
            arrange.Authorizations.AddRange(
                Valid("ends-now", now),
                Valid("ends-next", now.AddSeconds(1)),
                Valid("ends-last", now.AddDays(10)));
            await arrange.SaveChangesAsync(TestContext.Current.CancellationToken);
        }

        Identifier identifier = new(IdentifierType.Dns, "valid.example.test");
        AuthorizationStore store = Store();

        IReadOnlyList<Authorization> valid = await store.FindValidAsync("account-1", identifier, now, TestContext.Current.CancellationToken);
        Authorization? reusableNow = await store.FindReusableAsync("account-1", identifier, now, TestContext.Current.CancellationToken);
        Authorization? reusableUntilItsEnd = await store.FindReusableAsync("account-1", identifier, now.AddDays(10), TestContext.Current.CancellationToken);

        Assert.Equal(["ends-last", "ends-next"], valid.Select(authorization => authorization.Id).Order(StringComparer.Ordinal));
        Assert.Equal("ends-last", reusableNow?.Id);
        Assert.Null(reusableUntilItsEnd);
    }

    [Theory]
    [InlineData(AuthorizationStatus.Invalid)]
    [InlineData(AuthorizationStatus.Deactivated)]
    [InlineData(AuthorizationStatus.Revoked)]
    public async Task An_Authorization_that_is_not_valid_is_neither_valid_nor_reused_however_long_it_has_left(AuthorizationStatus status)
    {
        // RFC 8555 §7.1.6: only a valid Authorization proves control. The one that is not valid
        // outlives the valid one, so a lookup that ignored the status would pick it.
        DateTime now = _database.Clock.GetUtcNow().UtcDateTime;
        Authorization notValid = Valid("not-valid", now.AddDays(10));
        notValid.Status = status;

        await using (AcmeDbContext arrange = _database.NewContext())
        {
            arrange.Authorizations.AddRange(Valid("proven", now.AddDays(2)), notValid);
            await arrange.SaveChangesAsync(TestContext.Current.CancellationToken);
        }

        Identifier identifier = new(IdentifierType.Dns, "valid.example.test");
        AuthorizationStore store = Store();

        IReadOnlyList<Authorization> valid = await store.FindValidAsync("account-1", identifier, now, TestContext.Current.CancellationToken);
        Authorization? reusableNow = await store.FindReusableAsync("account-1", identifier, now, TestContext.Current.CancellationToken);
        Authorization? reusableAfterTheValidOneEnds = await store.FindReusableAsync("account-1", identifier, now.AddDays(3), TestContext.Current.CancellationToken);

        Assert.Equal(["proven"], valid.Select(authorization => authorization.Id));
        Assert.Equal("proven", reusableNow?.Id);
        Assert.Null(reusableAfterTheValidOneEnds);
    }

    [Fact]
    public async Task The_valid_Authorizations_for_an_Identifier_are_those_for_exactly_that_type_and_value()
    {
        // What a revocation takes back from the Account that ordered the certificate: an
        // Authorization for another name of the same type, or for the same value as another type,
        // proves control of something else and stays.
        DateTime now = _database.Clock.GetUtcNow().UtcDateTime;

        await using (AcmeDbContext arrange = _database.NewContext())
        {
            arrange.Authorizations.AddRange(
                Valid("proven", now.AddDays(2)),
                Valid("other-name", now.AddDays(2), IdentifierType.Dns, "other.example.test"),
                Valid("other-type", now.AddDays(2), IdentifierType.Ip, "192.0.2.1"),
                Valid("same-value-as-a-name", now.AddDays(2), IdentifierType.Dns, "192.0.2.1"));
            await arrange.SaveChangesAsync(TestContext.Current.CancellationToken);
        }

        IReadOnlyList<Authorization> byName = await Store().FindValidAsync(
            "account-1", new Identifier(IdentifierType.Dns, "valid.example.test"), now, TestContext.Current.CancellationToken);
        IReadOnlyList<Authorization> byAddress = await Store().FindValidAsync(
            "account-1", new Identifier(IdentifierType.Ip, "192.0.2.1"), now, TestContext.Current.CancellationToken);

        Assert.Equal(["proven"], byName.Select(authorization => authorization.Id));
        Assert.Equal(["other-type"], byAddress.Select(authorization => authorization.Id));
    }

    [Fact]
    public async Task The_reusable_Authorizations_of_all_Identifiers_of_an_Order_are_the_longest_lived_valid_ones_of_each()
    {
        // The same rule as for one Identifier, for each of them: valid, the Account's own, exactly
        // this Identifier, good past the moment asked for, and the longest-lived of those. An
        // Identifier of another type with the same value is another Identifier.
        DateTime now = _database.Clock.GetUtcNow().UtcDateTime;
        Authorization notValid = Valid("not-valid", now.AddDays(20));
        notValid.Status = AuthorizationStatus.Revoked;

        await using (AcmeDbContext arrange = _database.NewContext())
        {
            arrange.Accounts.Add(new Account { Id = "account-2", Thumbprint = TestHashes.Base64Url("thumbprint-2"), PublicKey = "{}", CreatedAtUtc = now, LastSeenAtUtc = now });
            arrange.Authorizations.AddRange(
                Valid("ends-soon", now.AddHours(1)),
                Valid("ends-next", now.AddDays(2)),
                Valid("ends-last", now.AddDays(10)),
                notValid,
                Valid("other-account", now.AddDays(20), accountId: "account-2"),
                Valid("address", now.AddDays(5), IdentifierType.Ip, "192.0.2.1"),
                Valid("other-type", now.AddDays(20), IdentifierType.Dns, "192.0.2.1"),
                Valid("unasked", now.AddDays(20), IdentifierType.Dns, "unasked.example.test"));
            await arrange.SaveChangesAsync(TestContext.Current.CancellationToken);
        }

        Identifier name = new(IdentifierType.Dns, "valid.example.test");
        Identifier address = new(IdentifierType.Ip, "192.0.2.1");
        Identifier unproven = new(IdentifierType.Dns, "unproven.example.test");

        IReadOnlyDictionary<Identifier, Authorization> reusable = await Store().FindReusableAsync(
            "account-1", [name, address, unproven], now.AddDays(1), TestContext.Current.CancellationToken);

        Assert.Equal("ends-last", reusable[name].Id);
        Assert.Equal("address", reusable[address].Id);
        Assert.Equal(2, reusable.Count);
    }

    [Fact]
    public async Task The_reusable_Authorizations_of_an_Order_of_100_Identifiers_are_looked_up_with_one_statement()
    {
        DateTime now = _database.Clock.GetUtcNow().UtcDateTime;
        List<Identifier> identifiers = [.. Enumerable.Range(0, Order.MaximumIdentifiers)
            .Select(index => new Identifier(IdentifierType.Dns, $"host{index}.example.test"))];

        await using (AcmeDbContext arrange = _database.NewContext())
        {
            arrange.Authorizations.AddRange(identifiers.Select(identifier =>
                Valid("proven-" + identifier.Value, now.AddDays(10), identifier.Type, identifier.Value)));
            await arrange.SaveChangesAsync(TestContext.Current.CancellationToken);
        }

        StatementCount statements = new();
        await using AcmeDbContext context = _database.NewContext(statements);

        IReadOnlyDictionary<Identifier, Authorization> reusable = await new AuthorizationStore(context)
            .FindReusableAsync("account-1", identifiers, now, TestContext.Current.CancellationToken);

        Assert.Equal(1, statements.Sent);
        Assert.Equal(identifiers.Count, reusable.Count);
    }

    private static Authorization Valid(
        string id,
        DateTime expiresAtUtc,
        IdentifierType identifierType = IdentifierType.Dns,
        string identifierValue = "valid.example.test",
        string accountId = "account-1") =>
        new()
        {
            CreatedAtUtc = expiresAtUtc - Authorization.ValidLifetime,
            Id = id,
            AccountId = accountId,
            IdentifierType = identifierType,
            IdentifierValue = identifierValue,
            Status = AuthorizationStatus.Valid,
            ExpiresAtUtc = expiresAtUtc,
        };

    private AuthorizationStore Store() => new(_database.NewContext());

    private static Authorization Unreferenced(string id, DateTime expiresAtUtc, AcmeDbContext context)
    {
        Authorization authorization = new()
        {
            CreatedAtUtc = expiresAtUtc - Authorization.PendingLifetime,
            Id = id,
            AccountId = "account-1",
            IdentifierType = IdentifierType.Dns,
            IdentifierValue = id + ".example.test",
            ExpiresAtUtc = expiresAtUtc,
            Challenges =
            [
                new Challenge { CreatedAtUtc = expiresAtUtc - Authorization.PendingLifetime, Id = "challenge-" + id, AuthorizationId = id, Type = "http-01", Token = Challenge.NewToken() },
            ],
        };
        context.Authorizations.Add(authorization);

        return authorization;
    }

    private async Task<IReadOnlyList<string>> RemainingAsync()
    {
        await using AcmeDbContext context = _database.NewContext();

        return await context.Authorizations
            .OrderBy(authorization => authorization.ExpiresAtUtc)
            .ThenBy(authorization => authorization.Id)
            .Select(authorization => authorization.Id)
            .ToListAsync(TestContext.Current.CancellationToken);
    }

    private async Task<IReadOnlyList<string>> RemainingChallengesAsync()
    {
        await using AcmeDbContext context = _database.NewContext();

        return await context.Challenges
            .OrderBy(challenge => challenge.Authorization.ExpiresAtUtc)
            .ThenBy(challenge => challenge.Id)
            .Select(challenge => challenge.Id)
            .ToListAsync(TestContext.Current.CancellationToken);
    }
}
