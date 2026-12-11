using Microsoft.EntityFrameworkCore;
using TameMyCerts.Acme.Domain.Accounts;
using TameMyCerts.Acme.Domain.Orders;
using TameMyCerts.Acme.Persistence.Stores;
using TameMyCerts.Acme.Tests;

namespace TameMyCerts.Acme.Persistence.Tests.Stores;

/// <summary>Which Challenge proved an Authorization, as the submission to the Certification Authority records it (ADR 0087).</summary>
public sealed class ChallengeStoreTests : IDisposable
{
    private readonly TestDatabase _database = new();

    public ChallengeStoreTests()
    {
        using AcmeDbContext context = _database.NewContext();
        DateTime now = _database.Clock.GetUtcNow().UtcDateTime;
        context.Accounts.Add(new Account { Id = "account-1", Thumbprint = TestHashes.Base64Url("thumbprint-1"), PublicKey = "{}", CreatedAtUtc = now, LastSeenAtUtc = now });
        context.Authorizations.AddRange(
            Proven("authorization-1", "www.example.test", now),
            Proven("authorization-2", "api.example.test", now),
            new Authorization
            {
                CreatedAtUtc = now,
                Id = "authorization-3",
                AccountId = "account-1",
                IdentifierType = IdentifierType.Dns,
                IdentifierValue = "pending.example.test",
                ExpiresAtUtc = now + Authorization.PendingLifetime,
                Challenges = [new Challenge { CreatedAtUtc = now, Id = "c3", AuthorizationId = "authorization-3", Type = "http-01", Token = Challenge.NewToken() }],
            });
        context.SaveChanges();
    }

    private static Authorization Proven(string id, string name, DateTime now) => new()
    {
        CreatedAtUtc = now,
        Id = id,
        AccountId = "account-1",
        IdentifierType = IdentifierType.Dns,
        IdentifierValue = name,
        Status = AuthorizationStatus.Valid,
        ExpiresAtUtc = now + Authorization.ValidLifetime,
        Challenges =
        [
            new Challenge { CreatedAtUtc = now, Id = id + "-a", AuthorizationId = id, Type = "http-01", Token = Challenge.NewToken(), Status = ChallengeStatus.Invalid },
            new Challenge { CreatedAtUtc = now, Id = id + "-b", AuthorizationId = id, Type = id == "authorization-1" ? "dns-01" : "tls-alpn-01", Token = Challenge.NewToken(), Status = ChallengeStatus.Valid },
        ],
    };

    public void Dispose() => _database.Dispose();

    private async Task QueueAsync(string accountId, string suffix, TimeSpan overdue)
    {
        await using AcmeDbContext context = _database.NewContext();
        DateTime now = _database.Clock.GetUtcNow().UtcDateTime;

        if (await context.Accounts.FindAsync([accountId], TestContext.Current.CancellationToken) is null)
        {
            context.Accounts.Add(new Account { Id = accountId, Thumbprint = TestHashes.Base64Url("t-" + accountId), PublicKey = "{}", CreatedAtUtc = now, LastSeenAtUtc = now });
        }

        context.Authorizations.Add(new Authorization
        {
            CreatedAtUtc = now,
            Id = "a-" + suffix,
            AccountId = accountId,
            IdentifierType = IdentifierType.Dns,
            IdentifierValue = suffix + ".example.test",
            ExpiresAtUtc = now + Authorization.PendingLifetime,
            Challenges =
            [
                new Challenge
                {
                    CreatedAtUtc = now,
                    Id = "c-" + suffix,
                    AuthorizationId = "a-" + suffix,
                    Type = "http-01",
                    Token = Challenge.NewToken(),
                    Status = ChallengeStatus.Processing,
                    NextAttemptAtUtc = now - overdue,
                },
            ],
        });
        await context.SaveChangesAsync(TestContext.Current.CancellationToken);
    }

    [Fact]
    public async Task Every_Account_with_a_due_Challenge_is_found_with_when_its_oldest_fell_due()
    {
        // More Accounts than the Validation engine has workers, and none cut off: which goes first
        // is the engine's choice, not the store's.
        await QueueAsync("a", "a1", TimeSpan.FromMinutes(60));
        await QueueAsync("a", "a2", TimeSpan.FromMinutes(1));
        await QueueAsync("b", "b1", TimeSpan.FromMinutes(30));
        await QueueAsync("c", "c1", TimeSpan.FromMinutes(-10));

        foreach (int number in Enumerable.Range(1, 25))
        {
            await QueueAsync($"many-{number:00}", $"m{number}", TimeSpan.FromMinutes(number));
        }

        await using AcmeDbContext context = _database.NewContext();
        DateTime now = _database.Clock.GetUtcNow().UtcDateTime;

        IReadOnlyList<DueAccount> due = await new ChallengeStore(context).DueAccountsAsync(now, TestContext.Current.CancellationToken);

        Assert.Equal(27, due.Count);
        Assert.Equal(now - TimeSpan.FromMinutes(60), Assert.Single(due, account => account.AccountId == "a").OldestDueAtUtc);
        Assert.Equal(now - TimeSpan.FromMinutes(30), Assert.Single(due, account => account.AccountId == "b").OldestDueAtUtc);
        Assert.DoesNotContain(due, account => account.AccountId == "c");
    }

    [Fact]
    public async Task Only_a_processing_Challenge_that_is_due_makes_its_Account_due()
    {
        // B's Challenge is settled but still carries the time of an attempt long past; what is
        // stored besides the status does not queue it.
        await QueueAsync("a", "a1", TimeSpan.FromMinutes(5));
        await QueueAsync("b", "b1", TimeSpan.FromHours(2));
        await using (AcmeDbContext writer = _database.NewContext())
        {
            Challenge settled = await writer.Challenges.SingleAsync(challenge => challenge.Id == "c-b1", TestContext.Current.CancellationToken);
            settled.Status = ChallengeStatus.Invalid;
            await writer.SaveChangesAsync(TestContext.Current.CancellationToken);
        }

        await using AcmeDbContext context = _database.NewContext();
        DateTime now = _database.Clock.GetUtcNow().UtcDateTime;
        ChallengeStore store = new(context);

        Assert.Equal("a", Assert.Single(await store.DueAccountsAsync(now, TestContext.Current.CancellationToken)).AccountId);
        Assert.Null(await store.NextDueAsync("b", now, [], TestContext.Current.CancellationToken));
    }

    [Fact]
    public async Task An_Account_s_next_Challenge_is_the_one_due_longest_that_is_not_left_out()
    {
        await QueueAsync("a", "a2", TimeSpan.FromMinutes(30));
        await QueueAsync("a", "a1", TimeSpan.FromMinutes(60));
        await QueueAsync("a", "a3", TimeSpan.FromMinutes(-1));
        await QueueAsync("b", "b1", TimeSpan.FromHours(2));
        await using AcmeDbContext context = _database.NewContext();
        DateTime now = _database.Clock.GetUtcNow().UtcDateTime;
        ChallengeStore store = new(context);

        Assert.Equal("c-a1", await store.NextDueAsync("a", now, [], TestContext.Current.CancellationToken));
        Assert.Equal("c-a2", await store.NextDueAsync("a", now, ["c-a1"], TestContext.Current.CancellationToken));
        Assert.Null(await store.NextDueAsync("a", now, ["c-a1", "c-a2"], TestContext.Current.CancellationToken));
    }

    [Fact]
    public async Task The_next_due_time_is_the_earliest_of_the_processing_Challenges_not_due_yet()
    {
        // A's Challenge is due already and B's settled one would fall due first: neither counts.
        await QueueAsync("a", "a1", TimeSpan.FromMinutes(5));
        await QueueAsync("a", "a2", TimeSpan.FromSeconds(-15));
        await QueueAsync("b", "b1", TimeSpan.FromSeconds(-1));
        await QueueAsync("b", "b2", TimeSpan.FromSeconds(-5));
        await using (AcmeDbContext writer = _database.NewContext())
        {
            Challenge settled = await writer.Challenges.SingleAsync(challenge => challenge.Id == "c-b1", TestContext.Current.CancellationToken);
            settled.Status = ChallengeStatus.Invalid;
            await writer.SaveChangesAsync(TestContext.Current.CancellationToken);
        }

        await using AcmeDbContext context = _database.NewContext();
        DateTime now = _database.Clock.GetUtcNow().UtcDateTime;
        ChallengeStore store = new(context);

        Assert.Equal(now + TimeSpan.FromSeconds(5), await store.NextDueAtAsync(now, TestContext.Current.CancellationToken));
        Assert.Equal(now + TimeSpan.FromSeconds(15), await store.NextDueAtAsync(now + TimeSpan.FromSeconds(5), TestContext.Current.CancellationToken));
        Assert.Null(await store.NextDueAtAsync(now + TimeSpan.FromSeconds(15), TestContext.Current.CancellationToken));
    }

    [Fact]
    public async Task Challenges_of_an_Account_due_at_the_same_moment_are_taken_in_identifier_order()
    {
        // Queued in the reverse order, so that the order of the rows decides nothing.
        await QueueAsync("a", "a2", TimeSpan.FromMinutes(10));
        await QueueAsync("a", "a1", TimeSpan.FromMinutes(10));
        await using AcmeDbContext context = _database.NewContext();

        Assert.Equal("c-a1", await new ChallengeStore(context).NextDueAsync("a", _database.Clock.GetUtcNow().UtcDateTime, [], TestContext.Current.CancellationToken));
    }

    [Fact]
    public async Task Overdue_Challenges_are_counted_and_sampled_oldest_first_and_by_identifier_at_a_tie()
    {
        // The two oldest fall due at the same moment and are queued in the reverse order, so that
        // the order of the rows decides nothing.
        await QueueAsync("a", "t2", TimeSpan.FromMinutes(10));
        await QueueAsync("a", "t1", TimeSpan.FromMinutes(10));
        await QueueAsync("a", "t0", TimeSpan.FromMinutes(5));
        await using AcmeDbContext context = _database.NewContext();
        DateTime now = _database.Clock.GetUtcNow().UtcDateTime;
        ChallengeStore store = new(context);

        OverdueChallenges overdue = await store.OverdueAsync(now, samples: 2, TestContext.Current.CancellationToken);

        Assert.Equal(3, overdue.Count);
        Assert.Equal(now - TimeSpan.FromMinutes(10), overdue.OldestDueAtUtc);
        Assert.Equal(["a-t1", "a-t2"], overdue.SampleAuthorizationIds);
        Assert.Equal(["a-t1", "a-t2", "a-t0"], (await store.OverdueAsync(now, samples: 3, TestContext.Current.CancellationToken)).SampleAuthorizationIds);
    }

    [Fact]
    public async Task A_due_Challenge_is_claimed_once_and_leaves_the_queue_until_the_claim_expires()
    {
        // ADR 0005: of the farm nodes that find it due, one attempts it. A node that never saves
        // leaves the claim to expire, and the Challenge falls due again for any node.
        await QueueAsync("a", "a1", TimeSpan.FromMinutes(5));
        await using AcmeDbContext context = _database.NewContext();
        DateTime now = _database.Clock.GetUtcNow().UtcDateTime;
        DateTime until = now + TimeSpan.FromMinutes(2);
        ChallengeStore store = new(context);
        CancellationToken cancellationToken = TestContext.Current.CancellationToken;

        Assert.True(await store.ClaimAsync("c-a1", now, until, cancellationToken));
        Assert.False(await store.ClaimAsync("c-a1", now, until, cancellationToken));
        Assert.False(await store.ClaimAsync("c-a1", until - TimeSpan.FromTicks(1), until + TimeSpan.FromMinutes(2), cancellationToken));
        Assert.Empty(await store.DueAccountsAsync(now, cancellationToken));
        Assert.Null(await store.NextDueAsync("a", now, [], cancellationToken));

        // Expired at the moment it ends.
        Assert.Equal("a", Assert.Single(await store.DueAccountsAsync(until, cancellationToken)).AccountId);
        Assert.Equal("c-a1", await store.NextDueAsync("a", until, [], cancellationToken));
        Assert.True(await store.ClaimAsync("c-a1", until, until + TimeSpan.FromMinutes(2), cancellationToken));
    }

    [Fact]
    public async Task Only_a_processing_Challenge_that_is_due_can_be_claimed()
    {
        await QueueAsync("a", "a1", TimeSpan.FromMinutes(-1));
        await using AcmeDbContext context = _database.NewContext();
        DateTime now = _database.Clock.GetUtcNow().UtcDateTime;
        ChallengeStore store = new(context);
        CancellationToken cancellationToken = TestContext.Current.CancellationToken;

        Assert.False(await store.ClaimAsync("c-a1", now, now + TimeSpan.FromMinutes(2), cancellationToken));
        Assert.False(await store.ClaimAsync("c3", now, now + TimeSpan.FromMinutes(2), cancellationToken));
        Assert.False(await store.ClaimAsync("authorization-1-b", now, now + TimeSpan.FromMinutes(2), cancellationToken));
        Assert.False(await store.ClaimAsync("no-such-challenge", now, now + TimeSpan.FromMinutes(2), cancellationToken));
    }

    [Fact]
    public async Task A_released_claim_puts_the_Challenge_back_in_the_queue_but_not_a_claim_another_node_took_since()
    {
        await QueueAsync("a", "a1", TimeSpan.FromMinutes(5));
        await using AcmeDbContext context = _database.NewContext();
        DateTime now = _database.Clock.GetUtcNow().UtcDateTime;
        DateTime mine = now + TimeSpan.FromMinutes(2);
        ChallengeStore store = new(context);
        CancellationToken cancellationToken = TestContext.Current.CancellationToken;

        Assert.True(await store.ClaimAsync("c-a1", now, mine, cancellationToken));
        await store.ReleaseAsync("c-a1", mine, cancellationToken);
        Assert.Equal("c-a1", await store.NextDueAsync("a", now, [], cancellationToken));

        // Another node's claim, taken after this node's expired, is not this node's to release.
        Assert.True(await store.ClaimAsync("c-a1", now, mine, cancellationToken));
        DateTime theirs = mine + TimeSpan.FromMinutes(2);
        Assert.True(await store.ClaimAsync("c-a1", mine, theirs, cancellationToken));
        await store.ReleaseAsync("c-a1", mine, cancellationToken);
        Assert.Null(await store.NextDueAsync("a", mine, [], cancellationToken));
    }

    [Fact]
    public async Task The_outcome_of_an_attempt_is_saved_with_the_end_of_its_claim()
    {
        // A retry due sooner than the claim would expire is attempted when it falls due.
        await QueueAsync("a", "a1", TimeSpan.FromMinutes(5));
        DateTime now = _database.Clock.GetUtcNow().UtcDateTime;
        CancellationToken cancellationToken = TestContext.Current.CancellationToken;
        await using (AcmeDbContext context = _database.NewContext())
        {
            ChallengeStore store = new(context);
            Assert.True(await store.ClaimAsync("c-a1", now, now + TimeSpan.FromMinutes(2), cancellationToken));
            Challenge challenge = (await store.FindDueAsync("c-a1", now, cancellationToken))!;
            challenge.NextAttemptAtUtc = now + TimeSpan.FromSeconds(10);

            Assert.True(await store.TrySaveAttemptAsync(challenge, cancellationToken));
        }

        await using AcmeDbContext reader = _database.NewContext();
        Assert.Equal("c-a1", await new ChallengeStore(reader).NextDueAsync("a", now + TimeSpan.FromSeconds(10), [], cancellationToken));
    }

    [Fact]
    public async Task The_valid_Challenge_of_each_asked_Authorization_gives_its_type_and_the_others_give_nothing()
    {
        await using AcmeDbContext context = _database.NewContext();

        IReadOnlyDictionary<string, string> types = await new ChallengeStore(context).ValidatedTypesAsync(
            ["authorization-1", "authorization-3", "authorization-9"],
            TestContext.Current.CancellationToken);

        KeyValuePair<string, string> only = Assert.Single(types);
        Assert.Equal("authorization-1", only.Key);
        Assert.Equal("dns-01", only.Value);
    }

    [Fact]
    public async Task Two_valid_Challenges_of_one_Authorization_give_the_first_by_identifier()
    {
        await using (AcmeDbContext writer = _database.NewContext())
        {
            writer.Challenges.Add(new Challenge { CreatedAtUtc = _database.Clock.GetUtcNow().UtcDateTime, Id = "authorization-2-a2", AuthorizationId = "authorization-2", Type = "dns-01", Token = Challenge.NewToken(), Status = ChallengeStatus.Valid });
            await writer.SaveChangesAsync(TestContext.Current.CancellationToken);
        }

        await using AcmeDbContext context = _database.NewContext();

        IReadOnlyDictionary<string, string> types = await new ChallengeStore(context).ValidatedTypesAsync(
            ["authorization-2"],
            TestContext.Current.CancellationToken);

        Assert.Equal("dns-01", types["authorization-2"]);
    }
}
