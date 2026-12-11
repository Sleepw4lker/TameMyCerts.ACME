using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Diagnostics;
using TameMyCerts.Acme.Domain.Directory;
using TameMyCerts.Acme.Persistence.Stores;

namespace TameMyCerts.Acme.Persistence.Tests.Stores;

/// <summary>
/// The Published Templates seen Servable at least once are recorded by Certification Authority and
/// template OID (ADR 0063), each insert a statement of its own: a duplicate key from another node is
/// success, any other failure is thrown once every other insert has been tried.
/// </summary>
public sealed class ServedCertificateTemplateStoreTests : IDisposable
{
    private static readonly ServedCertificateTemplate s_webServer = new("CONTOSO-ISSUING-CA", "1.3.6.1.4.1.311.21.8.1.2");
    private static readonly ServedCertificateTemplate s_otherCertificationAuthority = new("FABRIKAM-ISSUING-CA", "1.3.6.1.4.1.311.21.8.1.2");
    private static readonly ServedCertificateTemplate s_otherTemplate = new("CONTOSO-ISSUING-CA", "1.3.6.1.4.1.311.21.8.1.3");

    private readonly TestDatabase _database = new();

    public void Dispose() => _database.Dispose();

    private ServedCertificateTemplateStore Store(params IInterceptor[] interceptors)
    {
        DbContextOptionsBuilder<AcmeDbContext> options = new();
        _database.Configure(options);
        options.AddInterceptors(interceptors);

        return new ServedCertificateTemplateStore(_database.NewContext(), options.Options);
    }

    [Fact]
    public async Task Records_each_Published_Template_by_Certification_Authority_and_OID_and_reads_them_all_back()
    {
        await Store().AddAsync([s_webServer, s_otherCertificationAuthority], TestContext.Current.CancellationToken);
        await Store().AddAsync([s_otherTemplate], TestContext.Current.CancellationToken);
        await Store().AddAsync([], TestContext.Current.CancellationToken);

        IReadOnlyList<ServedCertificateTemplate> all = await Store().AllAsync(TestContext.Current.CancellationToken);

        Assert.Equal(
            [s_webServer, s_otherTemplate, s_otherCertificationAuthority],
            all.OrderBy(served => served.CertificationAuthorityName + " " + served.CertificateTemplateOid, StringComparer.Ordinal));
    }

    [Fact]
    public async Task One_another_node_records_in_between_is_a_duplicate_key_counted_as_success()
    {
        AnotherNodeInsertsFirst anotherNode = new(_database);

        await Store(anotherNode).AddAsync([s_webServer], TestContext.Current.CancellationToken);

        Assert.True(anotherNode.Inserted);
        Assert.Equal([s_webServer], await Store().AllAsync(TestContext.Current.CancellationToken));
    }

    [Fact]
    public async Task An_insert_that_fails_otherwise_is_thrown_once_the_others_are_recorded()
    {
        FirstInsertFails firstFails = new();

        DbUpdateException thrown = await Assert.ThrowsAsync<DbUpdateException>(
            () => Store(firstFails).AddAsync([s_webServer, s_otherTemplate], TestContext.Current.CancellationToken));

        Assert.Same(firstFails.Failure, thrown);
        Assert.Equal([s_otherTemplate], await Store().AllAsync(TestContext.Current.CancellationToken));
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task An_insert_that_fails_otherwise_is_thrown_though_a_template_of_the_same_Certification_Authority_or_OID_is_recorded(bool sameOid)
    {
        // Only the row for this Certification Authority and this OID together is the duplicate key
        // that counts as success; a row sharing one of the two is another Published Template.
        ServedCertificateTemplate recorded = sameOid ? s_otherCertificationAuthority : s_otherTemplate;
        await Store().AddAsync([recorded], TestContext.Current.CancellationToken);
        FirstInsertFails firstFails = new();

        DbUpdateException thrown = await Assert.ThrowsAsync<DbUpdateException>(
            () => Store(firstFails).AddAsync([s_webServer], TestContext.Current.CancellationToken));

        Assert.Same(firstFails.Failure, thrown);
        Assert.Equal([recorded], await Store().AllAsync(TestContext.Current.CancellationToken));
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

    /// <summary>Records the same Published Template through a context of its own just before the store's insert runs.</summary>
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
                other.ServedCertificateTemplates.Add(s_webServer with { });
                await other.SaveChangesAsync(cancellationToken);
            }

            return result;
        }
    }
}
