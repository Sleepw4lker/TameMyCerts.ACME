using Microsoft.EntityFrameworkCore;
using TameMyCerts.Acme.Persistence.Stores;

namespace TameMyCerts.Acme.Persistence.Tests.Stores;

/// <summary>
/// Nonces are database-backed (ADR 0005): one issued through one context is honoured, once, by
/// any other. Every store here is a fresh context, the way every request is.
/// </summary>
public sealed class NonceStoreTests : IDisposable
{
    private readonly TestDatabase _database = new();

    public void Dispose() => _database.Dispose();

    private NonceStore Store() => new(_database.NewContext(), _database.Clock);

    [Fact]
    public async Task A_nonce_is_good_for_exactly_one_use()
    {
        string nonce = await Store().IssueAsync(TestContext.Current.CancellationToken);

        Assert.True(await Store().ConsumeAsync(nonce, TestContext.Current.CancellationToken));
        Assert.False(await Store().ConsumeAsync(nonce, TestContext.Current.CancellationToken));
    }

    [Fact]
    public async Task A_nonce_that_was_never_issued_is_refused()
    {
        Assert.False(await Store().ConsumeAsync("AAAAAAAAAAAAAAAAAAAAAA", TestContext.Current.CancellationToken));
    }

    [Fact]
    public async Task A_nonce_lives_for_one_hour()
    {
        string stillGood = await Store().IssueAsync(TestContext.Current.CancellationToken);
        string expired = await Store().IssueAsync(TestContext.Current.CancellationToken);

        _database.Clock.Advance(TimeSpan.FromMinutes(59));
        Assert.True(await Store().ConsumeAsync(stillGood, TestContext.Current.CancellationToken));

        _database.Clock.Advance(TimeSpan.FromMinutes(1));
        Assert.False(await Store().ConsumeAsync(expired, TestContext.Current.CancellationToken));
    }

    [Fact]
    public async Task The_sweep_deletes_expired_nonces_oldest_first_in_batches_and_leaves_the_live_ones()
    {
        // Retention derived from purpose (ADR 0021): an hour after issue a nonce is of no use to
        // anyone, and a broken sweep is the one way this table grows without bound.
        string oldest = await Store().IssueAsync(TestContext.Current.CancellationToken);
        _database.Clock.Advance(TimeSpan.FromMinutes(1));
        string middle = await Store().IssueAsync(TestContext.Current.CancellationToken);
        _database.Clock.Advance(TimeSpan.FromMinutes(1));
        string newest = await Store().IssueAsync(TestContext.Current.CancellationToken);
        _database.Clock.Advance(TimeSpan.FromMinutes(1));
        string live = await Store().IssueAsync(TestContext.Current.CancellationToken);
        _database.Clock.Advance(TimeSpan.FromHours(1) - TimeSpan.FromMinutes(1));
        DateTime now = _database.Clock.GetUtcNow().UtcDateTime;

        int firstBatch = await Store().DeleteExpiredAsync(now, limit: 2, TestContext.Current.CancellationToken);
        IReadOnlyList<string> left = await RemainingAsync();
        int secondBatch = await Store().DeleteExpiredAsync(now, limit: 2, TestContext.Current.CancellationToken);
        int nothingLeft = await Store().DeleteExpiredAsync(now, limit: 2, TestContext.Current.CancellationToken);

        Assert.Equal(2, firstBatch);
        Assert.Equal([newest, live], left);
        Assert.DoesNotContain(oldest, left);
        Assert.DoesNotContain(middle, left);
        Assert.Equal(1, secondBatch);
        Assert.Equal(0, nothingLeft);
        Assert.Equal([live], await RemainingAsync());
        Assert.True(await Store().ConsumeAsync(live, TestContext.Current.CancellationToken));
    }

    [Fact]
    public async Task A_sweep_batch_takes_every_nonce_that_expires_with_its_last_one()
    {
        // The batch deletes the due rows no older than its last one, all of them, rather than
        // whichever of those tied with it the plan reaches first (ADR 0021): three nonces issued
        // at one moment go together in a batch of two, and the one after them stays for the next.
        string[] tied =
        [
            await Store().IssueAsync(TestContext.Current.CancellationToken),
            await Store().IssueAsync(TestContext.Current.CancellationToken),
            await Store().IssueAsync(TestContext.Current.CancellationToken),
        ];
        _database.Clock.Advance(TimeSpan.FromMinutes(1));
        string later = await Store().IssueAsync(TestContext.Current.CancellationToken);
        _database.Clock.Advance(TimeSpan.FromHours(2));
        DateTime now = _database.Clock.GetUtcNow().UtcDateTime;

        int firstBatch = await Store().DeleteExpiredAsync(now, limit: 2, TestContext.Current.CancellationToken);
        IReadOnlyList<string> left = await RemainingAsync();
        int secondBatch = await Store().DeleteExpiredAsync(now, limit: 2, TestContext.Current.CancellationToken);

        Assert.Equal(3, firstBatch);
        Assert.Equal([later], left);
        Assert.DoesNotContain(left, tied.Contains);
        Assert.Equal(1, secondBatch);
    }

    private async Task<IReadOnlyList<string>> RemainingAsync()
    {
        await using AcmeDbContext context = _database.NewContext();

        return await context.Nonces
            .OrderBy(nonce => nonce.ExpiresAtUtc)
            .Select(nonce => nonce.Value)
            .ToListAsync(TestContext.Current.CancellationToken);
    }

    [Fact]
    public async Task Every_nonce_is_distinct_and_lowercase_hex_which_is_base64url_with_one_case()
    {
        // Hex is within the base64url alphabet RFC 8555 requires, and having one case means a
        // lookup answers the same under SQL Server's case-insensitive default collation as here.
        HashSet<string> issued = [];

        for (int count = 0; count < 100; count++)
        {
            string nonce = await Store().IssueAsync(TestContext.Current.CancellationToken);

            Assert.Matches("^[0-9a-f]{32}$", nonce);
            Assert.True(issued.Add(nonce));
        }
    }

    [Fact]
    public async Task A_nonce_in_another_letter_case_is_not_the_one_issued()
    {
        // Both providers compare nonces ordinally: one the client changed the case of is
        // refused, badNonce, and the one issued is still good.
        string nonce = await Store().IssueAsync(TestContext.Current.CancellationToken);

        Assert.False(await Store().ConsumeAsync(nonce.ToUpperInvariant(), TestContext.Current.CancellationToken));
        Assert.True(await Store().ConsumeAsync(nonce, TestContext.Current.CancellationToken));
    }
}
