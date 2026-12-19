using Microsoft.Data.Sqlite;
using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Infrastructure;
using Microsoft.EntityFrameworkCore.Metadata;
using TameMyCerts.Acme.Domain.Accounts;
using TameMyCerts.Acme.Domain.Nonces;
using TameMyCerts.Acme.Tests;

namespace TameMyCerts.Acme.Persistence.Tests;

/// <summary>
/// The persistence model stays provider-neutral (ADR 0006). The fast suite proves that by running
/// on SQLite while a deployment runs on SQL Server.
/// </summary>
public sealed class AcmeDbContextTests : IDisposable
{
    private readonly SqliteConnection _database = new("DataSource=:memory:");

    public AcmeDbContextTests() => _database.Open();

    public void Dispose() => _database.Dispose();

    [Fact]
    public async Task Creates_its_schema_on_SQLite()
    {
        await using AcmeDbContext context = new(
            new DbContextOptionsBuilder<AcmeDbContext>().UseSqlite(_database).ConfigureWarnings(TestDatabaseConnection.FailOnUnorderedRowLimiting).Options);

        Assert.True(await context.Database.EnsureCreatedAsync(TestContext.Current.CancellationToken));
        Assert.True(await context.Database.CanConnectAsync(TestContext.Current.CancellationToken));
    }

    [Fact]
    public async Task On_SQL_Server_the_nonce_table_is_clustered_on_expiry_so_that_the_sweep_is_a_range_scan()
    {
        // ADR 0021: the sweep is the one query that touches many nonces. Read from the design-time
        // model rather than the server, since the annotation is what the schema is generated from.
        await using AcmeDbContext context = new(
            new DbContextOptionsBuilder<AcmeDbContext>()
                .UseSqlServer("Server=(local);Database=TameMyCertsAcme;Integrated Security=true;Encrypt=true")
                .ConfigureWarnings(TestDatabaseConnection.FailOnUnorderedRowLimiting)
                .Options);
        IEntityType nonces = context.GetService<IDesignTimeModel>().Model.FindEntityType(typeof(Nonce))!;

        IIndex expiry = Assert.Single(nonces.GetIndexes());

        Assert.Equal([nameof(Nonce.ExpiresAtUtc)], expiry.Properties.Select(property => property.Name));
        Assert.True(expiry.IsClustered());
        Assert.False(nonces.FindPrimaryKey()!.IsClustered());
    }

    [Fact]
    public async Task On_SQL_Server_the_database_is_created_with_simple_recovery_and_a_capped_log()
    {
        // The definition's statements are proven here, on the server the CI tier provides: the
        // test database is created through the same provisioner the installer will use (ADR 0021).
        Assert.SkipWhen(TestDatabaseConnection.SqlServer is null, "Set " + TestDatabaseConnection.SqlServerVariable + " to run against SQL Server.");

        using var database = TestDatabaseConnection.Open();
        DbContextOptionsBuilder<AcmeDbContext> options = new();
        database.Configure(options);
        await using AcmeDbContext context = new(options.Options);

        Assert.True(await context.Database.EnsureCreatedAsync(TestContext.Current.CancellationToken));
        string recoveryModel = await context.Database
            .SqlQueryRaw<string>("SELECT recovery_model_desc AS [Value] FROM sys.databases WHERE database_id = DB_ID()")
            .SingleAsync(TestContext.Current.CancellationToken);
        string log = await context.Database
            .SqlQueryRaw<string>(
                "SELECT CONCAT(max_size, ' ', growth, ' ', is_percent_growth) AS [Value] FROM sys.database_files WHERE type = 1")
            .SingleAsync(TestContext.Current.CancellationToken);

        Assert.Equal("SIMPLE", recoveryModel);

        // In 8 KB pages: a gigabyte cap, growing 64 MB at a time, never by a percentage.
        Assert.Equal("131072 8192 0", log);
    }

    private AcmeDbContext NewContext() =>
        new(new DbContextOptionsBuilder<AcmeDbContext>().UseSqlite(_database).ConfigureWarnings(TestDatabaseConnection.FailOnUnorderedRowLimiting).Options);

    private async Task SeedOneAccountAsync()
    {
        await using AcmeDbContext setup = NewContext();
        await setup.Database.EnsureCreatedAsync(TestContext.Current.CancellationToken);
        setup.Accounts.Add(new Account
        {
            Id = "account-1",
            Thumbprint = TestHashes.Base64Url("thumbprint-1"),
            PublicKey = "{}",
            CreatedAtUtc = DateTime.UnixEpoch,
            LastSeenAtUtc = DateTime.UnixEpoch,
        });
        await setup.SaveChangesAsync(TestContext.Current.CancellationToken);
    }

    [Fact]
    public void A_context_configured_without_a_relational_provider_is_refused_as_an_invalid_operation()
    {
        // The deadlock retry is set on the relational provider's options (ADR 0119), so a context
        // must have exactly one; without it there is nothing to set the retry on.
        using AcmeDbContext context = new(new DbContextOptionsBuilder<AcmeDbContext>().Options);

        Assert.Throws<InvalidOperationException>(() => context.Model);
    }

    [Fact]
    public async Task The_second_of_two_writers_to_save_the_same_row_is_refused()
    {
        // The token is application-managed rather than a SQL Server rowversion (ADR 0006), so
        // this has to be proven on SQLite: the provider contributes nothing to it.
        await SeedOneAccountAsync();

        await using AcmeDbContext first = NewContext();
        await using AcmeDbContext second = NewContext();
        Account firstCopy = await first.Accounts.SingleAsync(TestContext.Current.CancellationToken);
        Account secondCopy = await second.Accounts.SingleAsync(TestContext.Current.CancellationToken);

        firstCopy.LastSeenAtUtc = firstCopy.LastSeenAtUtc.AddHours(1);
        await first.SaveChangesAsync(TestContext.Current.CancellationToken);

        secondCopy.LastSeenAtUtc = secondCopy.LastSeenAtUtc.AddHours(2);

        await Assert.ThrowsAsync<DbUpdateConcurrencyException>(() =>
            second.SaveChangesAsync(TestContext.Current.CancellationToken));
    }

    [Fact]
    public async Task A_synchronous_save_rotates_the_token_too()
    {
        // Nothing in the ACME Server saves synchronously today; the guarantee must not depend on
        // that staying true.
        await SeedOneAccountAsync();

        await using AcmeDbContext first = NewContext();
        await using AcmeDbContext second = NewContext();
        Account firstCopy = await first.Accounts.SingleAsync(TestContext.Current.CancellationToken);
        Account secondCopy = await second.Accounts.SingleAsync(TestContext.Current.CancellationToken);

        firstCopy.LastSeenAtUtc = firstCopy.LastSeenAtUtc.AddHours(1);
        first.SaveChanges();

        secondCopy.LastSeenAtUtc = secondCopy.LastSeenAtUtc.AddHours(2);

        Assert.Throws<DbUpdateConcurrencyException>(() => second.SaveChanges());
    }

    [Fact]
    public async Task A_row_required_unchanged_that_another_writer_changed_makes_the_save_a_lost_race()
    {
        await SeedOneAccountAsync();

        await using AcmeDbContext first = NewContext();
        await using AcmeDbContext second = NewContext();
        Account firstCopy = await first.Accounts.SingleAsync(TestContext.Current.CancellationToken);
        Account secondCopy = await second.Accounts.SingleAsync(TestContext.Current.CancellationToken);

        firstCopy.Deactivate();
        await first.SaveChangesAsync(TestContext.Current.CancellationToken);

        second.RequireUnchanged(secondCopy);

        Assert.False(await second.TrySaveChangesAsync(TestContext.Current.CancellationToken));
        Assert.Equal(AccountStatus.Deactivated, secondCopy.Status);
    }

    [Fact]
    public async Task A_row_required_unchanged_keeps_its_token_so_that_another_writer_requiring_the_same_is_not_made_to_lose()
    {
        await SeedOneAccountAsync();

        await using AcmeDbContext first = NewContext();
        await using AcmeDbContext second = NewContext();
        Account firstCopy = await first.Accounts.SingleAsync(TestContext.Current.CancellationToken);
        Account secondCopy = await second.Accounts.SingleAsync(TestContext.Current.CancellationToken);
        Guid loaded = firstCopy.Version;

        first.RequireUnchanged(firstCopy);
        Assert.True(await first.TrySaveChangesAsync(TestContext.Current.CancellationToken));
        second.RequireUnchanged(secondCopy);
        Assert.True(await second.TrySaveChangesAsync(TestContext.Current.CancellationToken));

        Assert.Equal(loaded, firstCopy.Version);
        Assert.Equal(EntityState.Unchanged, first.Entry(firstCopy).State);
        await using AcmeDbContext reader = NewContext();
        Assert.Equal(loaded, (await reader.Accounts.SingleAsync(TestContext.Current.CancellationToken)).Version);
    }

    [Fact]
    public async Task A_row_required_unchanged_that_is_changed_as_well_has_its_token_rotated()
    {
        await SeedOneAccountAsync();

        await using AcmeDbContext context = NewContext();
        Account account = await context.Accounts.SingleAsync(TestContext.Current.CancellationToken);
        Guid loaded = account.Version;

        context.RequireUnchanged(account);
        account.Deactivate();
        await context.SaveChangesAsync(TestContext.Current.CancellationToken);

        Assert.NotEqual(loaded, account.Version);
    }

    [Fact]
    public async Task A_save_that_loses_a_race_forgets_the_rows_it_staged_for_insertion()
    {
        // The lost save rolled the insert back with everything else. Left staged, the row would go
        // in with whatever the same context saves next, half of an outcome that did not stand.
        await SeedOneAccountAsync();

        await using AcmeDbContext first = NewContext();
        await using AcmeDbContext second = NewContext();
        Account firstCopy = await first.Accounts.SingleAsync(TestContext.Current.CancellationToken);
        Account secondCopy = await second.Accounts.SingleAsync(TestContext.Current.CancellationToken);
        firstCopy.LastSeenAtUtc = firstCopy.LastSeenAtUtc.AddHours(1);
        await first.SaveChangesAsync(TestContext.Current.CancellationToken);

        secondCopy.LastSeenAtUtc = secondCopy.LastSeenAtUtc.AddHours(2);
        second.Nonces.Add(new Nonce { Value = "staged", ExpiresAtUtc = DateTime.UnixEpoch });

        Assert.False(await second.TrySaveChangesAsync(TestContext.Current.CancellationToken));
        await second.SaveChangesAsync(TestContext.Current.CancellationToken);

        await using AcmeDbContext check = NewContext();
        Assert.False(await check.Nonces.AnyAsync(TestContext.Current.CancellationToken));
    }

    [Fact]
    public async Task Discarding_pending_changes_forgets_staged_rows_and_puts_a_changed_row_back_to_what_was_loaded()
    {
        // A response built after a failed save reads the row from this context, so the row has to
        // say what the database still holds, not what the failed save tried to write; and the save
        // that follows must not carry the rows the failed one could not write.
        await SeedOneAccountAsync();

        await using AcmeDbContext context = NewContext();
        Account account = await context.Accounts.SingleAsync(TestContext.Current.CancellationToken);
        account.LastSeenAtUtc = account.LastSeenAtUtc.AddHours(1);
        Nonce staged = new() { Value = "staged", ExpiresAtUtc = DateTime.UnixEpoch };
        context.Nonces.Add(staged);
        context.ChangeTracker.DetectChanges();

        context.DiscardPendingChanges();

        Assert.Equal(DateTime.UnixEpoch, account.LastSeenAtUtc);
        Assert.Equal(EntityState.Unchanged, context.Entry(account).State);
        Assert.Equal(EntityState.Detached, context.Entry(staged).State);
    }
}
