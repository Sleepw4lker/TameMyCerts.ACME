namespace TameMyCerts.Acme.Persistence.SqlServer;

/// <summary>
/// How the ACME Server's database is created on SQL Server (ADR 0021): with the simple recovery
/// model and the transaction log's growth capped.
/// </summary>
/// <remarks>
/// <para>
/// The Express edition's size limit counts the data files only. A database inheriting the full
/// recovery model from the model database, with nobody taking log backups, grows its log until
/// the disk is full — long before the data comes near the limit, and the most common way an
/// Express deployment dies. ACME transaction state is nothing anyone point-in-time restores:
/// losing the last few minutes means clients retry, which they do anyway (ADR 0061).
/// </para>
/// <para>
/// The statements are the installer's to run, under the installing administrator's credentials;
/// the Enrollment Identity never holds the rights they need. They are built here, apart from the
/// code that executes them, so that what the installer does to a database is covered.
/// </para>
/// </remarks>
public static class SqlServerDatabaseDefinition
{
    /// <summary>
    /// A gigabyte of log for a database whose largest transaction is a batch of a thousand
    /// deletes: room for an order of magnitude more than that, and a bound the disk can be sized
    /// for.
    /// </summary>
    public const int LogMaximumSizeMegabytes = 1024;

    /// <summary>
    /// A fixed step rather than a percentage: a percentage grows faster the bigger the file is,
    /// which is the wrong way round for a file that is meant to stay small.
    /// </summary>
    public const int LogGrowthMegabytes = 64;

    /// <summary>The statements that create the database, in the order to run them, each on its own.</summary>
    public static IReadOnlyList<string> CreateStatements(string databaseName)
    {
        string validated = SqlServerIdentifier.Validated(databaseName, "A database name", nameof(databaseName));

        string bracketed = SqlServerIdentifier.Bracket(validated);
        string literal = SqlServerIdentifier.Literal(validated);

        return
        [
            $"CREATE DATABASE {bracketed};",
            $"ALTER DATABASE {bracketed} SET RECOVERY SIMPLE;",

            // The log's logical name is looked up rather than assumed to be the database's name
            // with '_log' appended, which is only what CREATE DATABASE happens to choose.
            $"DECLARE @log sysname = (SELECT name FROM sys.master_files WHERE database_id = DB_ID({literal}) AND type = 1); " +
            $"DECLARE @sql nvarchar(max) = N'ALTER DATABASE ' + QUOTENAME({literal}) + N' MODIFY FILE (NAME = ' + QUOTENAME(@log, '''') + " +
            $"N', MAXSIZE = {LogMaximumSizeMegabytes}MB, FILEGROWTH = {LogGrowthMegabytes}MB);'; " +
            "EXEC (@sql);",
        ];
    }
}
