using TameMyCerts.Acme.Persistence.SqlServer;

namespace TameMyCerts.Acme.Persistence.Tests.SqlServer;

/// <summary>
/// How the database is created (ADR 0021): with the simple recovery model, since nobody will
/// point-in-time restore ACME transaction state, and with the log's growth capped, since the log
/// is not counted against the Express edition's size limit and would fill the disk first.
/// </summary>
public sealed class SqlServerDatabaseDefinitionTests
{
    [Fact]
    public void Creates_the_database_then_sets_simple_recovery_then_caps_the_log()
    {
        IReadOnlyList<string> statements = SqlServerDatabaseDefinition.CreateStatements("TameMyCertsAcme");

        Assert.Equal(3, statements.Count);
        Assert.Equal("CREATE DATABASE [TameMyCertsAcme];", statements[0]);
        Assert.Equal("ALTER DATABASE [TameMyCertsAcme] SET RECOVERY SIMPLE;", statements[1]);

        // The log is capped at a gigabyte and grows by a fixed step rather than a percentage: a
        // percentage step grows faster the bigger the file is, which is the wrong way round for a
        // cap; a fixed step keeps every growth the same size.
        Assert.Equal(
            "DECLARE @log sysname = (SELECT name FROM sys.master_files WHERE database_id = DB_ID(N'TameMyCertsAcme') AND type = 1); " +
            "DECLARE @sql nvarchar(max) = N'ALTER DATABASE ' + QUOTENAME(N'TameMyCertsAcme') + N' MODIFY FILE (NAME = ' + QUOTENAME(@log, '''') + " +
            "N', MAXSIZE = 1024MB, FILEGROWTH = 64MB);'; " +
            "EXEC (@sql);",
            statements[2]);
    }

    [Fact]
    public void A_name_is_quoted_so_that_a_closing_bracket_or_a_quote_in_it_stays_in_it()
    {
        IReadOnlyList<string> statements = SqlServerDatabaseDefinition.CreateStatements("Acme]Test'Db");

        Assert.Equal("CREATE DATABASE [Acme]]Test'Db];", statements[0]);
        Assert.Contains("DB_ID(N'Acme]Test''Db')", statements[2]);
        Assert.Contains("QUOTENAME(N'Acme]Test''Db')", statements[2]);
    }

    [Theory]
    [InlineData("")]
    [InlineData("   ")]
    [InlineData("Acme\nTest")]
    public void A_name_that_is_empty_or_carries_a_control_character_is_refused(string databaseName)
    {
        ArgumentException refused = Assert.Throws<ArgumentException>(() => SqlServerDatabaseDefinition.CreateStatements(databaseName));

        Assert.Equal("databaseName", refused.ParamName);
        Assert.StartsWith(
            "A database name is between one and 128 characters with no control characters.",
            refused.Message,
            StringComparison.Ordinal);
    }

    [Fact]
    public void A_name_longer_than_an_identifier_can_be_is_refused()
    {
        Assert.Throws<ArgumentException>(() => SqlServerDatabaseDefinition.CreateStatements(new string('a', 129)));
        Assert.NotEmpty(SqlServerDatabaseDefinition.CreateStatements(new string('a', 128)));
    }
}
