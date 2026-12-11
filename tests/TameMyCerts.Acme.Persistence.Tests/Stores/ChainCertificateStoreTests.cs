using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Diagnostics;
using TameMyCerts.Acme.Domain.Issuance;
using TameMyCerts.Acme.Persistence.Stores;

namespace TameMyCerts.Acme.Persistence.Tests.Stores;

/// <summary>
/// Chain Certificates are stored once by thumbprint (ADR 0022), each insert a statement of its
/// own, and nothing about storing one can throw at the finalization that asks for it: a duplicate
/// key from another node is success, any other failure is handed back.
/// </summary>
public sealed class ChainCertificateStoreTests : IDisposable
{
    private static readonly ChainCertificate s_issuing = ChainCertificate.Of([0x30, 0x03, 0x02, 0x01, 0x01]);
    private static readonly ChainCertificate s_policy = ChainCertificate.Of([0x30, 0x03, 0x02, 0x01, 0x02]);
    private static readonly ChainCertificate s_renewedPolicy = ChainCertificate.Of([0x30, 0x03, 0x02, 0x01, 0x03]);

    private readonly TestDatabase _database = new();

    public void Dispose() => _database.Dispose();

    private ChainCertificateStore Store(params IInterceptor[] interceptors)
    {
        DbContextOptionsBuilder<AcmeDbContext> options = new();
        _database.Configure(options);
        options.AddInterceptors(interceptors);

        return new ChainCertificateStore(_database.NewContext(), options.Options);
    }

    private async Task<IReadOnlyList<byte[]>> StoredAsync()
    {
        await using AcmeDbContext context = _database.NewContext();

        return await context.ChainCertificates
            .Select(chainCertificate => chainCertificate.Thumbprint)
            .ToListAsync(TestContext.Current.CancellationToken);
    }

    [Fact]
    public async Task Stores_the_Chain_Certificates_not_stored_yet_and_leaves_the_others_as_they_are()
    {
        DbUpdateException? first = await Store().AddIfAbsentAsync([s_issuing, s_policy], TestContext.Current.CancellationToken);

        DbUpdateException? second = await Store().AddIfAbsentAsync([s_issuing, s_renewedPolicy, s_renewedPolicy], TestContext.Current.CancellationToken);

        Assert.Null(first);
        Assert.Null(second);
        Assert.Equal(3, (await StoredAsync()).Count);
    }

    [Fact]
    public async Task Finds_the_Chain_Certificates_stored_under_the_thumbprints_asked_for_and_leaves_out_the_unknown()
    {
        await Store().AddIfAbsentAsync([s_issuing, s_policy], TestContext.Current.CancellationToken);

        IReadOnlyList<ChainCertificate> found = await Store().FindAsync(
            [s_policy.Thumbprint, s_renewedPolicy.Thumbprint, s_issuing.Thumbprint],
            TestContext.Current.CancellationToken);
        IReadOnlyList<ChainCertificate> none = await Store().FindAsync([], TestContext.Current.CancellationToken);

        Assert.Equal(
            [Convert.ToHexString(s_issuing.Thumbprint), Convert.ToHexString(s_policy.Thumbprint)],
            found.Select(chainCertificate => Convert.ToHexString(chainCertificate.Thumbprint)).Order());
        Assert.Equal(s_issuing.Certificate, found.Single(chainCertificate => chainCertificate.Thumbprint.SequenceEqual(s_issuing.Thumbprint)).Certificate);
        Assert.Empty(none);
    }

    [Fact]
    public async Task A_Chain_Certificate_another_node_stores_in_between_is_a_duplicate_key_counted_as_success()
    {
        // The check found it absent; the other node's insert lands before this one's, which then
        // fails on the primary key. The row that won holds the same bytes.
        AnotherNodeInsertsFirst anotherNode = new(_database);

        DbUpdateException? failure = await Store(anotherNode).AddIfAbsentAsync([s_issuing], TestContext.Current.CancellationToken);

        Assert.True(anotherNode.Inserted);
        Assert.Null(failure);
        Assert.Single(await StoredAsync());
    }

    [Fact]
    public async Task An_insert_that_fails_otherwise_is_handed_back_not_thrown()
    {
        await using (AcmeDbContext context = _database.NewContext())
        {
            await TestDatabase.RefuseWritesAsync(context, "ChainCertificates", "INSERT", "disk full", TestContext.Current.CancellationToken);
        }

        DbUpdateException? failure = await Store().AddIfAbsentAsync([s_issuing, s_policy], TestContext.Current.CancellationToken);

        Assert.NotNull(failure);
        Assert.Empty(await StoredAsync());
    }

    [Fact]
    public async Task One_insert_failing_neither_stops_the_next_nor_is_forgotten_when_the_next_succeeds()
    {
        FirstInsertFails firstFails = new();

        DbUpdateException? failure = await Store(firstFails).AddIfAbsentAsync([s_issuing, s_policy], TestContext.Current.CancellationToken);

        Assert.Same(firstFails.Failure, failure);
        Assert.Equal([Convert.ToHexString(s_policy.Thumbprint)], (await StoredAsync()).Select(Convert.ToHexString));
    }

    /// <summary>Fails the first insert the way a full disk would, before it reaches the database, and lets every later one through.</summary>
    private sealed class FirstInsertFails : SaveChangesInterceptor
    {
        public DbUpdateException? Failure { get; private set; }

        public override ValueTask<InterceptionResult<int>> SavingChangesAsync(
            DbContextEventData eventData,
            InterceptionResult<int> result,
            CancellationToken cancellationToken = default)
        {
            if (Failure is null)
            {
                Failure = new DbUpdateException("disk full");
                throw Failure;
            }

            return ValueTask.FromResult(result);
        }
    }

    /// <summary>Inserts the same Chain Certificate through a context of its own just before the store's insert runs.</summary>
    private sealed class AnotherNodeInsertsFirst(TestDatabase database) : SaveChangesInterceptor
    {
        public bool Inserted { get; private set; }

        public override async ValueTask<InterceptionResult<int>> SavingChangesAsync(
            DbContextEventData eventData,
            InterceptionResult<int> result,
            CancellationToken cancellationToken = default)
        {
            if (!Inserted)
            {
                Inserted = true;
                await using AcmeDbContext other = database.NewContext();
                other.ChainCertificates.Add(ChainCertificate.Of(s_issuing.Certificate));
                await other.SaveChangesAsync(cancellationToken);
            }

            return result;
        }
    }
}
