using System.Diagnostics.CodeAnalysis;
using Microsoft.Data.SqlClient;
using Microsoft.EntityFrameworkCore;
using TameMyCerts.Acme.Persistence;
using TameMyCerts.Acme.Persistence.Schema;
using TameMyCerts.Acme.Persistence.SqlServer;

namespace TameMyCerts.Acme.Deployment;

/// <summary>
/// A SQL Server database reached with the credentials the connection string carries, which when the
/// installer runs are the installing administrator's.
/// </summary>
/// <remarks>
/// The adapter: it runs the definitions' statements and EF Core's migrator, and decides nothing
/// (ADR 0010). Creating a database and granting a login are server-level acts and go to
/// <c>master</c>; the schema and the grant's database half go to the database itself.
/// </remarks>
[ExcludeFromCodeCoverage(Justification =
    "Runs the definitions' statements and EF Core's migrator; every decision above it is covered (ADR 0010).")]
public sealed class SqlServerDeploymentTarget : IDatabaseDeploymentTarget
{
    private readonly string _connectionString;
    private readonly string _master;

    /// <summary>Targets the database the connection string names.</summary>
    /// <param name="connectionString">A SQL Server connection string that names its database.</param>
    /// <exception cref="DeploymentUsageException">The connection string does not name a database.</exception>
    public SqlServerDeploymentTarget(string connectionString)
    {
        SqlConnectionStringBuilder given = new(connectionString);

        if (string.IsNullOrWhiteSpace(given.InitialCatalog))
        {
            throw new DeploymentUsageException(
                "The connection string does not name a database: add Database=<name> to it.");
        }

        _connectionString = connectionString;
        DatabaseName = given.InitialCatalog;
        _master = new SqlConnectionStringBuilder(connectionString) { InitialCatalog = "master" }.ConnectionString;
    }

    /// <inheritdoc/>
    public string DatabaseName { get; }

    /// <inheritdoc/>
    public Task<bool> ExistsAsync(CancellationToken cancellationToken) =>
        SqlServerDatabaseProvisioner.DatabaseExistsAsync(_master, DatabaseName, cancellationToken);

    /// <inheritdoc/>
    public Task CreateAsync(CancellationToken cancellationToken) =>
        SqlServerDatabaseProvisioner.CreateDatabaseAsync(_master, DatabaseName, cancellationToken);

    /// <inheritdoc/>
    public async Task<DatabaseSchemaState> InspectAsync(CancellationToken cancellationToken)
    {
        await using AcmeDbContext context = NewContext();

        return await DatabaseSchema.InspectAsync(context, cancellationToken).ConfigureAwait(false);
    }

    /// <inheritdoc/>
    public async Task ApplyAsync(CancellationToken cancellationToken)
    {
        await using AcmeDbContext context = NewContext();

        await DatabaseSchema.ApplyAsync(context, cancellationToken).ConfigureAwait(false);
    }

    /// <inheritdoc/>
    public Task<string> HostNameAsync(CancellationToken cancellationToken) =>
        SqlServerDatabaseProvisioner.HostNameAsync(_master, cancellationToken);

    /// <inheritdoc/>
    public async Task GrantDataAccessAsync(string account, CancellationToken cancellationToken)
    {
        await SqlServerDatabaseProvisioner
            .ExecuteAsync(_master, SqlServerDataAccessDefinition.CreateLoginStatements(account), cancellationToken)
            .ConfigureAwait(false);

        await SqlServerDatabaseProvisioner
            .ExecuteAsync(_connectionString, SqlServerDataAccessDefinition.GrantStatements(account), cancellationToken)
            .ConfigureAwait(false);
    }

    /// <inheritdoc/>
    public Task WithdrawDataAccessAsync(string account, CancellationToken cancellationToken) =>
        SqlServerDatabaseProvisioner.ExecuteAsync(
            _connectionString, SqlServerDataAccessDefinition.WithdrawStatements(account), cancellationToken);

    private AcmeDbContext NewContext() =>
        new(new DbContextOptionsBuilder<AcmeDbContext>().UseSqlServer(_connectionString).Options);
}
