using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Infrastructure;
using Microsoft.EntityFrameworkCore.Metadata;
using TameMyCerts.Acme.Domain;
using TameMyCerts.Acme.Domain.Accounts;
using TameMyCerts.Acme.Domain.Orders;
using TameMyCerts.Acme.Persistence.Schema;
using TameMyCerts.Acme.Tests;

namespace TameMyCerts.Acme.Persistence.Tests.Schema;

/// <summary>
/// The migrations the installer applies and the model the ACME Server runs against are one schema
/// stated twice (ADR 0029). This is what keeps the two statements the same, and pins what of the
/// model the migrations cannot state.
/// </summary>
public sealed class MigrationsTests
{
    [Fact]
    public void The_committed_migrations_are_what_the_model_would_generate()
    {
        // The failure this prevents is silent and expensive: a column added to the model and not to
        // a migration installs a database without it, and the ACME Server then starts happily —
        // its schema check compares migrations, which match — and fails on the first query that
        // touches the column. Run build's dotnet-ef to add the migration this asks for.
        using AcmeDbContext context = Context();

        Assert.False(context.Database.HasPendingModelChanges());
    }

    [Fact]
    public void Every_versioned_row_compares_its_version_on_save()
    {
        // The one part of the model the migrations cannot hold: the version is the same column
        // whether or not EF Core compares it when it updates the row, so the check above does not
        // see the comparison go. Without it two writers who loaded the same row both save, and
        // the second silently overwrites the first (ADR 0005).
        using AcmeDbContext context = Context();
        IEntityType[] versioned = [.. context.Model.GetEntityTypes()
            .Where(entityType => entityType.ClrType.IsAssignableTo(typeof(IVersioned)))
            .OrderBy(entityType => entityType.ClrType.Name, StringComparer.Ordinal)];

        Assert.Equal(
            [nameof(Account), nameof(Authorization), nameof(Challenge), nameof(Order)],
            versioned.Select(entityType => entityType.ClrType.Name));
        Assert.All(versioned, entityType =>
            Assert.True(entityType.FindProperty(nameof(IVersioned.Version))!.IsConcurrencyToken, entityType.ClrType.Name));
    }

    [Fact]
    public void There_is_at_least_one_migration_for_the_installer_to_apply()
    {
        // Without one, every deployment's schema would read as absent and no ACME Server would
        // start — and the check that says so would be the only thing that noticed.
        using AcmeDbContext context = Context();

        Assert.NotEmpty(DatabaseSchema.Known(context));
    }

    [Fact]
    public void A_migration_is_named_so_that_its_order_is_its_identifier()
    {
        // EF Core orders migrations by identifier, and the ACME Server reports the first one an
        // upgrade is missing. A name that did not sort by date would make that report misleading.
        using AcmeDbContext context = Context();

        Assert.All(DatabaseSchema.Known(context), migration =>
            Assert.Matches("^[0-9]{14}_[A-Za-z0-9]+$", migration));
    }

    /// <summary>
    /// The same context <c>dotnet ef</c> is handed, so that what these tests read is the model the
    /// migrations were generated from. Nothing connects: the model is read, never a database.
    /// </summary>
    /// <remarks>
    /// Built afresh every time rather than taken from the model EF Core caches for every context
    /// with the same options, which is built once per process by whichever test asks first.
    /// Mutation testing switches its changes to the configuration on and off inside one test host:
    /// with the cached model these tests would read the model built before the change, and would
    /// not count as running the configuration at all.
    /// </remarks>
    private static AcmeDbContext Context()
    {
        using AcmeDbContext designTime = new DesignTimeAcmeDbContextFactory().CreateDbContext([]);
        var options = (DbContextOptions<AcmeDbContext>)designTime.GetService<IDbContextOptions>();

        return new AcmeDbContext(
            new DbContextOptionsBuilder<AcmeDbContext>(options).EnableServiceProviderCaching(false).ConfigureWarnings(TestDatabaseConnection.FailOnUnorderedRowLimiting).Options);
    }
}
