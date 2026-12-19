using Microsoft.Data.SqlClient;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Logging;
using TameMyCerts.Acme.Domain.Nonces;
using TameMyCerts.Acme.Persistence.SqlServer;
using TameMyCerts.Acme.Tests;

namespace TameMyCerts.Acme.Persistence.Tests.SqlServer;

/// <summary>
/// The busy database for real: a deadlock, a lock timeout, a command timeout and a full connection
/// pool, each provoked on SQL Server, are what <see cref="DatabaseFailure"/> calls busy, and a read
/// chosen as a deadlock victim is run once more and answers (ADR 0119). SQL Server tier only: SQLite
/// has neither the locks nor the numbers.
/// </summary>
public sealed class DatabaseFailureOnSqlServerTests : IDisposable
{
    private static readonly TimeSpan s_patience = TimeSpan.FromSeconds(60);

    private readonly TestDatabase _database = new();

    public void Dispose() => _database.Dispose();

    private static void RequireSqlServer() =>
        Assert.SkipWhen(
            TestDatabaseConnection.SqlServer is null,
            "Locks, deadlocks and the connection pool are SQL Server's; set " + TestDatabaseConnection.SqlServerVariable + " to run against it.");

    private async Task<SqlConnection> ConnectAsync(CancellationToken cancellationToken)
    {
        SqlConnection connection = new(_database.ConnectionString);
        await connection.OpenAsync(cancellationToken);

        return connection;
    }

    private static async Task ExecuteAsync(SqlConnection connection, string sql, CancellationToken cancellationToken, SqlTransaction? transaction = null)
    {
        await using SqlCommand command = new(sql, connection, transaction);
        await command.ExecuteNonQueryAsync(cancellationToken);
    }

    private async Task AddNoncesAsync(CancellationToken cancellationToken, params string[] values)
    {
        await using AcmeDbContext context = _database.NewContext();
        DateTime expiry = new(2026, 3, 1, 13, 0, 0, DateTimeKind.Utc);

        foreach (string value in values)
        {
            expiry = expiry.AddMinutes(1);
            context.Nonces.Add(new Nonce { Value = value, ExpiresAtUtc = expiry });
        }

        await context.SaveChangesAsync(cancellationToken);
    }

    private static async Task<short> SessionOfAsync(SqlConnection connection, CancellationToken cancellationToken)
    {
        await using SqlCommand command = new("SELECT @@SPID", connection);

        return (short)(await command.ExecuteScalarAsync(cancellationToken))!;
    }

    /// <summary>Waits until one session waits for a lock the other holds.</summary>
    private async Task WaitUntilBlockedAsync(short waiting, short holding, CancellationToken cancellationToken)
    {
        await using SqlConnection observer = await ConnectAsync(cancellationToken);
        DateTime giveUp = DateTime.UtcNow + s_patience;

        while (DateTime.UtcNow < giveUp)
        {
            await using SqlCommand command = new(
                "SELECT COUNT(*) FROM sys.dm_exec_requests WHERE session_id = @waiting AND blocking_session_id = @holding",
                observer);
            command.Parameters.AddWithValue("@waiting", waiting);
            command.Parameters.AddWithValue("@holding", holding);

            if ((int)(await command.ExecuteScalarAsync(cancellationToken))! > 0)
            {
                return;
            }

            await Task.Delay(50, cancellationToken);
        }

        Assert.Fail($"Session {waiting} was never blocked by session {holding}.");
    }

    [Fact]
    public async Task A_deadlock_victim_is_a_busy_database()
    {
        RequireSqlServer();
        CancellationToken cancellationToken = TestContext.Current.CancellationToken;
        await AddNoncesAsync(cancellationToken, "first", "second");
        await using SqlConnection holder = await ConnectAsync(cancellationToken);
        await using SqlConnection victim = await ConnectAsync(cancellationToken);
        short holderSession = await SessionOfAsync(holder, cancellationToken);
        short victimSession = await SessionOfAsync(victim, cancellationToken);
        await ExecuteAsync(victim, "SET DEADLOCK_PRIORITY LOW", cancellationToken);
        await using SqlTransaction holding = holder.BeginTransaction();
        await using SqlTransaction losing = victim.BeginTransaction();

        await ExecuteAsync(holder, "DELETE FROM Nonces WHERE Value = 'first'", cancellationToken, holding);
        await ExecuteAsync(victim, "DELETE FROM Nonces WHERE Value = 'second'", cancellationToken, losing);
        Task crossing = ExecuteAsync(holder, "DELETE FROM Nonces WHERE Value = 'second'", cancellationToken, holding);
        await WaitUntilBlockedAsync(holderSession, victimSession, cancellationToken);

        SqlException deadlock = await Assert.ThrowsAsync<SqlException>(
            () => ExecuteAsync(victim, "DELETE FROM Nonces WHERE Value = 'first'", cancellationToken, losing).WaitAsync(s_patience, cancellationToken));
        await crossing.WaitAsync(s_patience, cancellationToken);

        Assert.Equal(1205, deadlock.Number);
        Assert.True(DatabaseFailure.IsDeadlockVictim(deadlock));
        Assert.Equal("chosen as a deadlock victim (SQL Server error 1205)", DatabaseFailure.BusyReason(deadlock));
    }

    [Fact]
    public async Task A_lock_request_that_timed_out_is_a_busy_database()
    {
        RequireSqlServer();
        CancellationToken cancellationToken = TestContext.Current.CancellationToken;
        await AddNoncesAsync(cancellationToken, "held");
        await using SqlConnection holder = await ConnectAsync(cancellationToken);
        await using SqlTransaction holding = holder.BeginTransaction();
        await ExecuteAsync(holder, "DELETE FROM Nonces WHERE Value = 'held'", cancellationToken, holding);
        await using SqlConnection waiter = await ConnectAsync(cancellationToken);
        await ExecuteAsync(waiter, "SET LOCK_TIMEOUT 200", cancellationToken);

        SqlException timeout = await Assert.ThrowsAsync<SqlException>(
            () => ExecuteAsync(waiter, "DELETE FROM Nonces WHERE Value = 'held'", cancellationToken));

        Assert.Equal(1222, timeout.Number);
        Assert.Equal("a lock request timed out (SQL Server error 1222)", DatabaseFailure.BusyReason(timeout));
    }

    [Fact]
    public async Task A_command_that_ran_past_its_timeout_is_a_busy_database()
    {
        RequireSqlServer();
        CancellationToken cancellationToken = TestContext.Current.CancellationToken;
        await using AcmeDbContext context = _database.NewContext();
        context.Database.SetCommandTimeout(1);

        Exception timeout = await Assert.ThrowsAnyAsync<Exception>(
            () => context.Database.ExecuteSqlRawAsync("WAITFOR DELAY '00:00:05'", cancellationToken));

        Assert.Equal("a command ran past its command timeout", DatabaseFailure.BusyReason(timeout));
        Assert.False(DatabaseFailure.IsUnreachable(timeout));
    }

    [Fact]
    public async Task A_pool_with_no_connection_free_is_a_busy_database()
    {
        RequireSqlServer();
        CancellationToken cancellationToken = TestContext.Current.CancellationToken;
        string onePooled = new SqlConnectionStringBuilder(_database.ConnectionString)
        {
            MaxPoolSize = 1,
            ConnectTimeout = 1,
            ApplicationName = "pool-" + Guid.NewGuid().ToString("N"),
        }.ConnectionString;
        DbContextOptions<AcmeDbContext> options = new DbContextOptionsBuilder<AcmeDbContext>().UseSqlServer(onePooled).ConfigureWarnings(TestDatabaseConnection.FailOnUnorderedRowLimiting).Options;
        await using AcmeDbContext holding = new(options);
        await using AcmeDbContext waiting = new(options);

        try
        {
            await holding.Database.OpenConnectionAsync(cancellationToken);

            Exception exhausted = await Assert.ThrowsAnyAsync<Exception>(() => waiting.Nonces.CountAsync(cancellationToken));

            Assert.Equal("no connection of the pool came free within the connect timeout", DatabaseFailure.BusyReason(exhausted));
        }
        finally
        {
            await holding.Database.CloseConnectionAsync();
            SqlConnection.ClearPool(new SqlConnection(onePooled));
        }
    }

    [Fact]
    public async Task A_read_chosen_as_a_deadlock_victim_is_run_once_more_and_answers()
    {
        RequireSqlServer();
        CancellationToken cancellationToken = TestContext.Current.CancellationToken;
        await AddNoncesAsync(cancellationToken, "first", "second");

        // The reader keeps its shared lock on each row it has read until the statement ends
        // (REPEATABLE READ), and gives way in a deadlock (LOW): a read that holds one row and waits
        // for the next, while the holder of the next waits for the first.
        using CapturedLog log = new();
        await using AcmeDbContext reading = _database.NewContext(log);
        await reading.Database.OpenConnectionAsync(cancellationToken);
        await reading.Database.ExecuteSqlRawAsync("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ; SET DEADLOCK_PRIORITY LOW", cancellationToken);
        short readerSession = await SessionOfAsync((SqlConnection)reading.Database.GetDbConnection(), cancellationToken);

        await using SqlConnection holder = await ConnectAsync(cancellationToken);
        short holderSession = await SessionOfAsync(holder, cancellationToken);
        await using SqlTransaction holding = holder.BeginTransaction();
        await ExecuteAsync(holder, "DELETE FROM Nonces WHERE Value = 'second'", cancellationToken, holding);

        Task<List<string>> read = reading.Nonces.OrderBy(nonce => nonce.ExpiresAtUtc).Select(nonce => nonce.Value).ToListAsync(cancellationToken);
        await WaitUntilBlockedAsync(readerSession, holderSession, cancellationToken);

        // The cycle closes: the holder waits for the row the read holds. The read is the victim,
        // its statement is rolled back, the holder's delete goes through, and the read, run again,
        // waits for the holder's transaction like any other.
        Task crossing = ExecuteAsync(holder, "DELETE FROM Nonces WHERE Value = 'first'", cancellationToken, holding);
        await crossing.WaitAsync(s_patience, cancellationToken);
        await holding.CommitAsync(cancellationToken);

        List<string> answered = await read.WaitAsync(s_patience, cancellationToken);

        Assert.Empty(answered);

        // The deadlock was answered by the second run, so the Diagnostic Log has no Error for it
        // (#1925). A read is chosen while its rows are read, after its statement started, so
        // Entity Framework Core writes no failed statement for it at all.
        Assert.DoesNotContain(log.Lines, line => line.Level >= LogLevel.Error);
    }

    [Fact]
    public async Task A_sweep_chosen_as_a_deadlock_victim_is_run_once_more_and_leaves_no_error()
    {
        RequireSqlServer();
        CancellationToken cancellationToken = TestContext.Current.CancellationToken;
        await AddNoncesAsync(cancellationToken, "first", "second");

        // The sweep deletes in expiry order, the table's clustering, and gives way in a deadlock
        // (LOW): it holds the first row and waits for the second, while the holder of the second
        // waits for the first. This is the retention sweep's batch delete of #1925.
        using CapturedLog log = new();
        await using AcmeDbContext sweeping = _database.NewContext(log);
        await sweeping.Database.OpenConnectionAsync(cancellationToken);
        await sweeping.Database.ExecuteSqlRawAsync("SET DEADLOCK_PRIORITY LOW", cancellationToken);
        short sweeperSession = await SessionOfAsync((SqlConnection)sweeping.Database.GetDbConnection(), cancellationToken);

        await using SqlConnection holder = await ConnectAsync(cancellationToken);
        short holderSession = await SessionOfAsync(holder, cancellationToken);
        await using SqlTransaction holding = holder.BeginTransaction();
        await ExecuteAsync(holder, "DELETE FROM Nonces WHERE Value = 'second'", cancellationToken, holding);

        DateTime cutOff = new(2026, 3, 1, 14, 0, 0, DateTimeKind.Utc);
        Task<int> sweep = sweeping.Nonces.Where(nonce => nonce.ExpiresAtUtc <= cutOff).ExecuteDeleteAsync(cancellationToken);
        await WaitUntilBlockedAsync(sweeperSession, holderSession, cancellationToken);

        // The cycle closes: the sweep is the victim and its delete is rolled back whole, the
        // holder deletes both rows, and the sweep, run again, finds none left.
        Task crossing = ExecuteAsync(holder, "DELETE FROM Nonces WHERE Value = 'first'", cancellationToken, holding);
        await crossing.WaitAsync(s_patience, cancellationToken);
        await holding.CommitAsync(cancellationToken);

        int swept = await sweep.WaitAsync(s_patience, cancellationToken);

        Assert.Equal(0, swept);
        Assert.DoesNotContain(log.Lines, line => line.Level >= LogLevel.Error);
        CapturedLogLine failed = Assert.Single(log.FailedStatements);
        Assert.Equal(LogLevel.Information, failed.Level);
        Assert.Contains("DELETE", failed.Message, StringComparison.Ordinal);
    }
}
