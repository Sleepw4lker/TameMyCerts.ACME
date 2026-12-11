using Microsoft.Data.SqlClient;
using Microsoft.Data.Sqlite;
using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Diagnostics;
using Microsoft.EntityFrameworkCore.Infrastructure;
using Microsoft.EntityFrameworkCore.Migrations;
using TameMyCerts.Acme.Persistence;
using TameMyCerts.Acme.Persistence.Schema;
using TameMyCerts.Acme.Persistence.SqlServer;

namespace TameMyCerts.Acme.Tests;

/// <summary>
/// One database for the life of a test: SQLite in memory by default, or a database of its own on
/// the SQL Server that <see cref="SqlServerVariable"/> names, created the way the installer
/// creates one and dropped afterwards.
/// </summary>
/// <remarks>
/// The fast suite runs on SQLite. The same suite runs on SQL Server Express in CI, which is what
/// makes the provider-neutrality claim a proof rather than an intention (ADR 0006, ADR 0010):
/// every test that opens one of these runs there unchanged. The variable holds a connection
/// string to the server; whatever database it names is ignored, since each test gets its own.
/// The file is linked into every suite that touches the database, which is why its namespace
/// is none of theirs.
/// </remarks>
public sealed class TestDatabaseConnection : IDisposable
{
    public const string SqlServerVariable = "TAMEMYCERTS_ACME_TEST_SQLSERVER";

    /// <summary>What EF Core calls its history table, which nothing but this file needs to name.</summary>
    private const string HistoryTable = "__EFMigrationsHistory";

    private readonly SqliteConnection? _sqlite;
    private readonly string? _masterConnectionString;
    private readonly string? _databaseName;
    private bool _disposed;

    private TestDatabaseConnection(SqliteConnection sqlite)
    {
        _sqlite = sqlite;
        Description = "SQLite in memory";
    }

    private TestDatabaseConnection(string masterConnectionString, string databaseName)
    {
        _masterConnectionString = masterConnectionString;
        _databaseName = databaseName;
        ConnectionString = new SqlConnectionStringBuilder(masterConnectionString) { InitialCatalog = databaseName }.ConnectionString;
        Description = "SQL Server database " + databaseName;
    }

    /// <summary>The server the suite runs against when it is not SQLite, as configured; null otherwise.</summary>
    public static string? SqlServer
    {
        get
        {
            string? value = Environment.GetEnvironmentVariable(SqlServerVariable);

            return string.IsNullOrWhiteSpace(value) ? null : value;
        }
    }

    public string Description { get; }

    /// <summary>The connection string of the SQL Server database, or null on SQLite, which has none worth sharing.</summary>
    public string? ConnectionString { get; }

    public static TestDatabaseConnection Open()
    {
        if (SqlServer is string server)
        {
            string master = new SqlConnectionStringBuilder(server) { InitialCatalog = "master" }.ConnectionString;
            string name = "TameMyCertsAcmeTest_" + Guid.NewGuid().ToString("N");
            SqlServerDatabaseProvisioner.CreateDatabaseAsync(master, name, CancellationToken.None).GetAwaiter().GetResult();

            return new TestDatabaseConnection(master, name);
        }

        // Named and shared, so that ConfigureWithConnectionPerContext can open further connections
        // to the same database; this one keeps it alive, since an in-memory database goes with its
        // last connection.
        SqliteConnection sqlite = new(new SqliteConnectionStringBuilder
        {
            DataSource = "acme-test-" + Guid.NewGuid().ToString("N"),
            Mode = SqliteOpenMode.Memory,
            Cache = SqliteCacheMode.Shared,
        }.ConnectionString);
        sqlite.Open();

        return new TestDatabaseConnection(sqlite);
    }

    /// <summary>
    /// Every context on the one SQLite connection: what the fast suite runs on, where work done
    /// one request at a time needs nothing more.
    /// </summary>
    public void Configure(DbContextOptionsBuilder builder)
    {
        if (_sqlite is not null)
        {
            builder.UseSqlite(_sqlite);
        }
        else
        {
            builder.UseSqlServer(ConnectionString!);
        }

        builder.ConfigureWarnings(FailOnUnorderedRowLimiting);
    }

    /// <summary>
    /// Every context on a connection of its own to the same database, as on SQL Server: for
    /// requests that run at the same time. A <see cref="SqliteConnection"/> is not thread-safe
    /// (it keeps its commands in a plain list), so contexts sharing one from several threads can
    /// corrupt it, and the corruption surfaces later, as a <see cref="NullReferenceException"/>
    /// from <see cref="SqliteConnection.Close"/> when the database is disposed.
    /// </summary>
    public void ConfigureWithConnectionPerContext(DbContextOptionsBuilder builder)
    {
        if (_sqlite is not null)
        {
            // Unpooled, so that no connection outlives its context and keeps the database alive
            // after Dispose.
            builder.UseSqlite(new SqliteConnectionStringBuilder(_sqlite.ConnectionString) { Pooling = false }.ConnectionString);
        }
        else
        {
            builder.UseSqlServer(ConnectionString!);
        }

        builder.ConfigureWarnings(FailOnUnorderedRowLimiting);
    }

    /// <summary>
    /// Makes a query that limits its rows without an order fail, rather than log EF Core's
    /// warning, in every context a test opens: which of several matching rows such a query
    /// returns, or which of them a limited write takes, is up to the plan. Every test context is
    /// configured with it, whichever way it is built; the ACME Server itself logs the warning
    /// rather than fail a request or a background cycle on it.
    /// </summary>
    public static void FailOnUnorderedRowLimiting(WarningsConfigurationBuilder warnings) =>
        warnings.Throw(CoreEventId.RowLimitingOperationWithoutOrderByWarning);

    /// <summary>
    /// Puts the ACME Server's schema in the database the way a deployment gets it: on SQL Server by
    /// applying the migrations the installer applies, and on SQLite from the model — migrations are
    /// generated for SQL Server alone (ADR 0029) — with the same migrations recorded as applied.
    /// Either way what the suite runs against is a database the ACME Server will start against,
    /// so the schema check it makes at startup is made for real (ADR 0010).
    /// </summary>
    public void CreateSchema(AcmeDbContext context)
    {
        if (_sqlite is null)
        {
            DatabaseSchema.ApplyAsync(context, CancellationToken.None).GetAwaiter().GetResult();

            return;
        }

        context.Database.EnsureCreated();
        RecordSchemaAs(context, DatabaseSchema.Known(context));
    }

    /// <summary>
    /// Makes the database record exactly these migrations as applied, whatever its tables actually
    /// are: how a test stands in for a deployment whose database was left behind by an upgrade
    /// that was never run, or made by a version later than the binaries.
    /// </summary>
    public static void RecordSchemaAs(AcmeDbContext context, IEnumerable<string> migrations)
    {
        IHistoryRepository history = context.GetService<IHistoryRepository>();
        string version = typeof(DbContext).Assembly.GetName().Version!.ToString();

        context.Database.ExecuteSqlRaw(history.GetCreateIfNotExistsScript());
        context.Database.ExecuteSqlRaw($"DELETE FROM {HistoryTable}");

        foreach (string migration in migrations)
        {
            context.Database.ExecuteSqlRaw(history.GetInsertScript(new HistoryRow(migration, version)));
        }
    }

    /// <summary>A fresh context on this database, the way every request gets one of its own.</summary>
    public AcmeDbContext NewContext()
    {
        DbContextOptionsBuilder<AcmeDbContext> options = new();
        Configure(options);

        return new AcmeDbContext(options.Options);
    }

    /// <summary>
    /// Idempotent, because the test host's factory disposes twice — once itself and once from
    /// its asynchronous dispose — and a database can be dropped only once.
    /// </summary>
    public void Dispose()
    {
        if (_disposed)
        {
            return;
        }

        _disposed = true;

        if (_sqlite is not null)
        {
            _sqlite.Dispose();

            return;
        }

        // Connections the test pooled to the database would keep it from being dropped, and would
        // never be reused anyway: the next test's database has another name.
        using (SqlConnection pooled = new(ConnectionString!))
        {
            SqlConnection.ClearPool(pooled);
        }

        string bracketed = "[" + _databaseName!.Replace("]", "]]", StringComparison.Ordinal) + "]";
        using SqlConnection master = new(_masterConnectionString!);
        master.Open();
        using SqlCommand drop = master.CreateCommand();
        drop.CommandText =
            $"ALTER DATABASE {bracketed} SET SINGLE_USER WITH ROLLBACK IMMEDIATE; DROP DATABASE {bracketed};";
        drop.ExecuteNonQuery();
    }
}
