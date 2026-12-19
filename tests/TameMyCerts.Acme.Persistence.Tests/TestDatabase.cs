using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Diagnostics;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Time.Testing;
using TameMyCerts.Acme.Tests;

namespace TameMyCerts.Acme.Persistence.Tests;

/// <summary>
/// One database for the life of a test — SQLite in memory, or a database of its own on SQL
/// Server when the suite runs there (<see cref="TestDatabaseConnection"/>) — with a fresh context
/// on demand so that a test can act as two writers who have each loaded their own copy of a row.
/// </summary>
public sealed class TestDatabase : IDisposable
{
    private readonly TestDatabaseConnection _connection = TestDatabaseConnection.Open();

    public TestDatabase()
    {
        using AcmeDbContext context = NewContext();
        _connection.CreateSchema(context);
    }

    public FakeTimeProvider Clock { get; } = new(new DateTimeOffset(2026, 3, 1, 12, 0, 0, TimeSpan.Zero));

    /// <summary>The SQL Server database's connection string, for a test that opens connections of its own; null on SQLite.</summary>
    public string? ConnectionString => _connection.ConnectionString;

    public AcmeDbContext NewContext() => _connection.NewContext();

    /// <summary>A fresh context on this database that sends its statements through the interceptor.</summary>
    public AcmeDbContext NewContext(IInterceptor interceptor)
    {
        DbContextOptionsBuilder<AcmeDbContext> builder = new();
        Configure(builder);
        builder.AddInterceptors(interceptor);

        return new AcmeDbContext(builder.Options);
    }

    /// <summary>
    /// A fresh context on this database that writes its log to <paramref name="log"/> and sends its
    /// statements through the interceptors. A logger factory of its own gives the context an
    /// internal service provider of its own, so none is cached for it.
    /// </summary>
    public AcmeDbContext NewContext(ILoggerFactory log, params IInterceptor[] interceptors)
    {
        DbContextOptionsBuilder<AcmeDbContext> builder = new();
        Configure(builder);
        builder.UseLoggerFactory(log).EnableServiceProviderCaching(false).AddInterceptors(interceptors);

        return new AcmeDbContext(builder.Options);
    }

    /// <summary>Points a context's options at this database, for a test that adds to them.</summary>
    public void Configure(DbContextOptionsBuilder builder) => _connection.Configure(builder);

    /// <summary>Options for a context of its own on this database, the way a store opens one.</summary>
    public DbContextOptions<AcmeDbContext> Options()
    {
        DbContextOptionsBuilder<AcmeDbContext> builder = new();
        Configure(builder);

        return builder.Options;
    }

    /// <summary>
    /// Makes every write of one kind — <c>INSERT</c> or <c>UPDATE</c> — to a table fail with the
    /// message in the error, the way a full disk would. A trigger on SQLite; on SQL Server a
    /// check constraint named for the message, since a trigger there collides with the OUTPUT
    /// clause the provider writes with, and a constraint refuses both kinds of write alike.
    /// </summary>
    public static Task RefuseWritesAsync(AcmeDbContext context, string table, string operation, string message, CancellationToken cancellationToken) =>
        context.Database.ExecuteSqlRawAsync(
            TestDatabaseConnection.SqlServer is null
                ? $"CREATE TRIGGER refuse BEFORE {operation} ON {table} BEGIN SELECT RAISE(ABORT, '{message}'); END;"
                : $"ALTER TABLE {table} WITH NOCHECK ADD CONSTRAINT [{message}] CHECK (1 = 0);",
            cancellationToken);

    public void Dispose() => _connection.Dispose();
}
