using System.Linq.Expressions;
using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.ChangeTracking;
using Microsoft.EntityFrameworkCore.Diagnostics;
using Microsoft.EntityFrameworkCore.Infrastructure;
using TameMyCerts.Acme.Domain;
using TameMyCerts.Acme.Domain.Accounts;
using TameMyCerts.Acme.Domain.Directory;
using TameMyCerts.Acme.Domain.Issuance;
using TameMyCerts.Acme.Domain.Nonces;
using TameMyCerts.Acme.Domain.Orders;
using TameMyCerts.Acme.Persistence.Configurations;
using TameMyCerts.Acme.Persistence.SqlServer;

namespace TameMyCerts.Acme.Persistence;

/// <summary>
/// The ACME Server's durable state. No state is held in process memory (ADR 0005): the deployment
/// is a single node, but everything is built so that a farm is a configuration change.
/// </summary>
/// <remarks>
/// ADR 0006: the context is used directly behind narrow domain-shaped stores; there is no
/// repository layer. The model stays provider-neutral, which the test suite proves by running
/// against SQLite while a deployment runs against SQL Server.
/// <para>
/// Every table lands in the lab's failure artifacts. When a nightly lab run fails, the lab exports
/// every table of every user database on the ACME Host to CSV, listed from the database rather than
/// named, so a table added here is exported without any change over there
/// (TameMyCerts/TameMyCerts-Pester-Tests#230, <c>Export-AcmeLogs.ps1</c>). It writes a column as
/// <c>&lt;redacted&gt;</c> only when its name matches <c>Secret|Hmac|Password|PrivateKey</c>
/// (PowerShell's <c>-match</c>: case-insensitive, anywhere in the name). A table or column that
/// holds secret material, such as External Account Binding HMAC keys, therefore either gets a name
/// that matches that pattern, or is excluded in <c>Export-AcmeLogs.ps1</c> before it is added here.
/// <c>DatabaseExportTests</c> fails on any column whose name suggests a secret, unless the export
/// blanks it or the test's allowlist gives the reason it may be exported (no secret in it, or
/// excluded over there).
/// </para>
/// </remarks>
public class AcmeDbContext(DbContextOptions<AcmeDbContext> options) : DbContext(options)
{
    /// <summary>Accounts, keyed by identifier and unique by key thumbprint.</summary>
    public DbSet<Account> Accounts => Set<Account>();

    /// <summary>The Account Key History: a row for every key an Account has used, with when it took effect.</summary>
    public DbSet<AccountKeyHistoryEntry> AccountKeyHistory => Set<AccountKeyHistoryEntry>();

    /// <summary>Nonces issued and not yet consumed or swept.</summary>
    public DbSet<Nonce> Nonces => Set<Nonce>();

    /// <summary>Orders, each for one certificate from one Certificate Template.</summary>
    public DbSet<Order> Orders => Set<Order>();

    /// <summary>Authorizations, shared by every Order that holds them.</summary>
    public DbSet<Authorization> Authorizations => Set<Authorization>();

    /// <summary>Challenges, which also form the Validation queue.</summary>
    public DbSet<Challenge> Challenges => Set<Challenge>();

    /// <summary>Issuance Records: one per certificate the ACME Server submitted and had issued.</summary>
    public DbSet<IssuanceRecord> IssuanceRecords => Set<IssuanceRecord>();

    /// <summary>Cached chains: one per Issuance Record whose chain is still cached, deleted by the cache sweep.</summary>
    public DbSet<CachedChain> CachedChains => Set<CachedChain>();

    /// <summary>Chain Certificates, each stored once by thumbprint for every cached chain that carries it.</summary>
    public DbSet<ChainCertificate> ChainCertificates => Set<ChainCertificate>();

    /// <summary>The Published Templates seen Servable at least once, so that one that stops being so is told from one that never was.</summary>
    public DbSet<ServedCertificateTemplate> ServedCertificateTemplates => Set<ServedCertificateTemplate>();

    /// <inheritdoc/>
    /// <remarks>Rotates the concurrency token of every row being updated first.</remarks>
    public override int SaveChanges(bool acceptAllChangesOnSuccess)
    {
        RotateConcurrencyTokens();

        return base.SaveChanges(acceptAllChangesOnSuccess);
    }

    /// <inheritdoc/>
    /// <remarks>Rotates the concurrency token of every row being updated first.</remarks>
    public override Task<int> SaveChangesAsync(bool acceptAllChangesOnSuccess, CancellationToken cancellationToken = default)
    {
        RotateConcurrencyTokens();

        return base.SaveChangesAsync(acceptAllChangesOnSuccess, cancellationToken);
    }

    /// <summary>
    /// Saves, unless another writer got to one of the rows first (ADR 0005: the deployment is a
    /// single node, but built so a farm is a configuration change). On a lost race every pending
    /// change is dropped — rows staged for insertion are forgotten, and every loaded row that
    /// carries a concurrency token is reloaded to what that writer made it, the untouched ones
    /// included, since a response is built from them too — and false is returned. What stands is
    /// that writer's outcome, whole: never half of this one's.
    /// </summary>
    public async Task<bool> TrySaveChangesAsync(CancellationToken cancellationToken)
    {
        try
        {
            // Stryker disable once Boolean : ConfigureAwait(true) is equivalent without a synchronization context
            await SaveChangesAsync(cancellationToken).ConfigureAwait(false);

            return true;
        }
        catch (DbUpdateConcurrencyException)
        {
            // Stryker disable once Boolean : ConfigureAwait(true) is equivalent without a synchronization context
            await ForgetLostRaceAsync(cancellationToken).ConfigureAwait(false);

            return false;
        }
    }

    /// <summary>
    /// What <see cref="TrySaveChangesAsync"/> does on a lost race, for a store that saves in steps
    /// of its own and lost at one of them: every pending change is dropped, rows staged for
    /// insertion are forgotten, and every loaded row that carries a concurrency token is reloaded
    /// to what the other writer made it.
    /// </summary>
    internal async Task ForgetLostRaceAsync(CancellationToken cancellationToken)
    {
        foreach (EntityEntry entry in ChangeTracker.Entries().ToArray())
        {
            if (entry.State is EntityState.Added)
            {
                entry.State = EntityState.Detached;
            }
            else if (entry.Entity is IVersioned)
            {
                // Stryker disable once Boolean : ConfigureAwait(true) is equivalent without a synchronization context
                await entry.ReloadAsync(cancellationToken).ConfigureAwait(false);
            }
        }
    }

    /// <summary>
    /// Drops every change not yet saved, after a save that failed for a reason other than a lost
    /// race: rows staged for insertion are forgotten, and every changed row is put back to what was
    /// loaded or last saved. A save that follows writes only what is changed after this, rather
    /// than meeting the same failure again over the rows the failed one carried.
    /// </summary>
    public void DiscardPendingChanges()
    {
        foreach (EntityEntry entry in ChangeTracker.Entries().ToArray())
        {
            if (entry.State is EntityState.Added)
            {
                entry.State = EntityState.Detached;
            }
            else if (entry.State is EntityState.Modified)
            {
                // Stryker disable once Statement : EF Core already puts a Modified entry's values back when it becomes Unchanged
                entry.CurrentValues.SetValues(entry.OriginalValues);
                entry.State = EntityState.Unchanged;
            }
        }
    }

    /// <summary>
    /// Takes every change not yet saved as saved, after a save that threw although the database
    /// had committed it: the context then holds what the database holds, and a save that follows
    /// writes only what is changed after this, rather than inserting the same rows a second time.
    /// Changes are detected first, since accepting alone leaves a property set since the last
    /// detection to be found, and written, by the next save.
    /// </summary>
    public void AcceptPendingChanges()
    {
        ChangeTracker.DetectChanges();
        ChangeTracker.AcceptAllChanges();
    }

    /// <summary>
    /// Whether the statement this context ran last may be run once more if it was chosen as a
    /// deadlock victim, as <see cref="DeadlockRetryInterceptor"/> noted it.
    /// </summary>
    internal bool LastStatementRetriesOnDeadlock { get; set; }

    /// <summary>
    /// Whether the operation <see cref="DeadlockRetryExecutionStrategy"/> runs now is in its first
    /// run, so that it still has its run once more left.
    /// </summary>
    internal bool DeadlockRetryLeft { get; set; }

    /// <summary>
    /// Whether the failure that ended the statement this context ran last is one
    /// <see cref="DeadlockRetryExecutionStrategy"/> answers by running the operation once more: a
    /// deadlock victim, of a statement <see cref="DeadlockRetryInterceptor"/> noted as retriable, in
    /// the operation's first run. The strategy decides by it, and the failed statement's log line
    /// is lowered by it, so the two cannot disagree.
    /// </summary>
    internal bool RunsOnceMore(Exception exception) =>
        DeadlockRetryLeft && LastStatementRetriesOnDeadlock && DatabaseFailure.IsDeadlockVictim(exception);

    /// <summary>
    /// Runs a deadlocked read, or single conditional write, once more, whoever configured the context
    /// and on whichever relational provider (<see cref="DeadlockRetryInterceptor"/>,
    /// <see cref="DeadlockRetryExecutionStrategy"/>, ADR 0119). The interceptor writes Entity Framework
    /// Core's line for a failed statement in place of EF Core's own, which is switched off here, so
    /// that a statement run once more is not logged as an Error.
    /// </summary>
    protected override void OnConfiguring(DbContextOptionsBuilder optionsBuilder)
    {
        ArgumentNullException.ThrowIfNull(optionsBuilder);

        RelationalOptionsExtension provider = optionsBuilder.Options.Extensions.OfType<RelationalOptionsExtension>().Single();
        ((IDbContextOptionsBuilderInfrastructure)optionsBuilder).AddOrUpdateExtension(
            provider.WithExecutionStrategyFactory(dependencies => new DeadlockRetryExecutionStrategy(dependencies)));
        optionsBuilder.AddInterceptors(DeadlockRetryInterceptor.Instance);
        optionsBuilder.ConfigureWarnings(warnings => warnings.Ignore(RelationalEventId.CommandError));
    }

    /// <summary>
    /// Applies every entity configuration in this assembly, and on SQL Server the ordinal collation
    /// of the ASCII columns, which SQLite has no name for and needs no more than it compares already.
    /// </summary>
    protected override void OnModelCreating(ModelBuilder modelBuilder)
    {
        modelBuilder.ApplyConfigurationsFromAssembly(typeof(AcmeDbContext).Assembly);

        if (Database.IsSqlServer())
        {
            ColumnTypes.CompareAsciiOrdinally(modelBuilder.Model);
        }
    }

    /// <summary>
    /// Makes the next save a lost race, as a change to the row itself would, should another writer
    /// have changed this loaded row since it was read, without changing it: the save writes the
    /// row's concurrency token back as it is, on the condition that the row still holds it. A
    /// decision taken from the row then stands or falls with the save that acts on it, while
    /// another writer that only reads the row, and requires the same of it, is not made to lose.
    /// </summary>
    public void RequireUnchanged(IVersioned row) =>
        Entry(row).Property(tracked => tracked.Version).IsModified = true;

    /// <summary>
    /// Takes one property of a loaded row as saved with <paramref name="value"/>, after a
    /// conditional write put that value in the database without the change tracker: a later save
    /// of the row for another reason must not write it again.
    /// </summary>
    public void MarkSaved<TEntity, TProperty>(TEntity row, Expression<Func<TEntity, TProperty>> property, TProperty value)
        where TEntity : class
    {
        PropertyEntry<TEntity, TProperty> saved = Entry(row).Property(property);
        saved.OriginalValue = value;
        saved.IsModified = false;
    }

    /// <summary>
    /// Replaces the concurrency token of every row about to be updated, which is what makes it a
    /// token: a writer that loaded the row before this save no longer matches it. A row whose one
    /// change is the token it is required to still hold (<see cref="RequireUnchanged"/>) keeps it.
    /// </summary>
    private void RotateConcurrencyTokens()
    {
        foreach (EntityEntry<IVersioned> entry in ChangeTracker.Entries<IVersioned>())
        {
            if (entry.State is EntityState.Modified
                && entry.Properties.Any(property => property.IsModified && property.Metadata.Name != nameof(IVersioned.Version)))
            {
                entry.Entity.Version = Guid.NewGuid();
            }
        }
    }
}
