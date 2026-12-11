using System.Diagnostics.CodeAnalysis;
using Microsoft.Data.SqlClient;

namespace TameMyCerts.Acme.Persistence.SqlServer;

/// <summary>
/// Creates the ACME Server's database on a SQL Server the way <see cref="SqlServerDatabaseDefinition"/>
/// says to, and runs the statements that grant the Enrollment Identity its data access: connected
/// under whoever may do those things, which is the installing administrator, never the Enrollment
/// Identity itself.
/// </summary>
/// <remarks>
/// The adapter over SqlClient: it runs the statements and decides nothing (ADR 0010). What the
/// statements are is covered where they are built; that they do what they say is proven by the
/// test tier that runs on SQL Server Express, which creates every database it uses through here.
/// </remarks>
[ExcludeFromCodeCoverage(Justification =
    "Runs the definitions' statements over SqlClient and decides nothing; the definitions are covered (ADR 0010).")]
public static class SqlServerDatabaseProvisioner
{
    /// <summary>Whether the server already has a database of that name.</summary>
    public static async Task<bool> DatabaseExistsAsync(
        string masterConnectionString,
        string databaseName,
        CancellationToken cancellationToken)
    {
        await using SqlConnection connection = new(masterConnectionString);
        await connection.OpenAsync(cancellationToken).ConfigureAwait(false);

        await using SqlCommand command = connection.CreateCommand();
        command.CommandText = "SELECT 1 FROM sys.databases WHERE name = @name";
        command.Parameters.AddWithValue("@name", databaseName);

        return await command.ExecuteScalarAsync(cancellationToken).ConfigureAwait(false) is not null;
    }

    /// <summary>
    /// The NetBIOS name of the computer the server runs on, as the server reports it: the physical
    /// node under a clustered instance, so that it compares with the name of the computer asking.
    /// </summary>
    public static async Task<string> HostNameAsync(string masterConnectionString, CancellationToken cancellationToken)
    {
        await using SqlConnection connection = new(masterConnectionString);
        await connection.OpenAsync(cancellationToken).ConfigureAwait(false);

        await using SqlCommand command = connection.CreateCommand();
        command.CommandText =
            "SELECT CONVERT(nvarchar(128), COALESCE(" +
            "SERVERPROPERTY('ComputerNamePhysicalNetBIOS'), SERVERPROPERTY('MachineName'), @@SERVERNAME))";

        return await command.ExecuteScalarAsync(cancellationToken).ConfigureAwait(false) as string ?? string.Empty;
    }

    /// <summary>Creates the database with the settings ADR 0021 prescribes: simple recovery, the log's growth capped.</summary>
    public static Task CreateDatabaseAsync(
        string masterConnectionString,
        string databaseName,
        CancellationToken cancellationToken) =>
        ExecuteAsync(masterConnectionString, SqlServerDatabaseDefinition.CreateStatements(databaseName), cancellationToken);

    /// <summary>Runs the given statements, each on its own, against whatever the connection string names.</summary>
    [SuppressMessage("Security", "CA2100:Review SQL queries for security vulnerabilities", Justification =
        "The statements are the installer's DDL from SqlServerDatabaseDefinition and SqlServerDataAccessDefinition " +
        "(ADR 0021, ADR 0029, ADR 0057). CREATE DATABASE and CREATE LOGIN take identifiers, which no parameter can " +
        "carry, so the names in them are validated and quoted by SqlServerIdentifier, where that quoting is covered.")]
    public static async Task ExecuteAsync(
        string connectionString,
        IEnumerable<string> statements,
        CancellationToken cancellationToken)
    {
        await using SqlConnection connection = new(connectionString);
        await connection.OpenAsync(cancellationToken).ConfigureAwait(false);

        foreach (string statement in statements)
        {
            await using SqlCommand command = connection.CreateCommand();
            command.CommandText = statement;
            await command.ExecuteNonQueryAsync(cancellationToken).ConfigureAwait(false);
        }
    }
}
