using Microsoft.Data.SqlClient;
using Microsoft.Data.Sqlite;
using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Diagnostics;
using Microsoft.EntityFrameworkCore.Storage;
using TameMyCerts.Acme.Domain.Nonces;
using TameMyCerts.Acme.Persistence.SqlServer;
using TameMyCerts.Acme.Validation.Tests;

namespace TameMyCerts.Acme.Persistence.Tests.SqlServer;

/// <summary>
/// A read, or a single conditional statement written with <c>ExecuteUpdate</c> or
/// <c>ExecuteDelete</c>, chosen as a deadlock victim is run once more: SQL Server rolled the
/// statement back, so a second run cannot apply it twice. Nothing else is retried: not a save, which
/// can be several statements, not a statement inside a transaction, which the deadlock rolled back
/// whole, not a second deadlock, and not any other failure (ADR 0119). Every context gets the
/// strategy and the interceptor, whoever configured it. The SQL Server tier deadlocks a read for real
/// (<see cref="DatabaseFailureOnSqlServerTests"/>).
/// </summary>
public sealed class DeadlockRetryInterceptorTests : IDisposable
{
    private readonly TestDatabase _database = new();

    public void Dispose() => _database.Dispose();

    private static Nonce NewNonce(string value, int minute) =>
        new() { Value = value, ExpiresAtUtc = new DateTime(2026, 3, 1, 13, minute, 0, DateTimeKind.Utc) };

    /// <summary>Runs an operation through the context's own strategy, as EF Core runs a query or a save.</summary>
    private static Task<string> RunAsync(AcmeDbContext context, Func<int, string> attempt)
    {
        int runs = 0;

        return context.Database.CreateExecutionStrategy().ExecuteAsync(
            0,
            (_, _, _) => Task.FromResult(attempt(++runs)),
            verifySucceeded: null,
            TestContext.Current.CancellationToken);
    }

    private static string FailFirst(int run, int number) => run is 1 ? throw SqlFailures.WithNumber(number) : $"run {run}";

    [Fact]
    public async Task Every_context_runs_its_operations_through_the_strategy()
    {
        await using AcmeDbContext context = _database.NewContext();

        IExecutionStrategy strategy = context.Database.CreateExecutionStrategy();

        Assert.IsType<DeadlockRetryExecutionStrategy>(strategy);
        Assert.True(strategy.RetriesOnFailure);
    }

    [Fact]
    public async Task A_read_chosen_as_a_deadlock_victim_is_run_once_more_and_answers()
    {
        CancellationToken cancellationToken = TestContext.Current.CancellationToken;
        await using AcmeDbContext context = _database.NewContext();
        await context.Nonces.CountAsync(cancellationToken);

        Assert.Equal("run 2", await RunAsync(context, run => FailFirst(run, 1205)));
    }

    [Fact]
    public async Task A_conditional_write_chosen_as_a_deadlock_victim_is_run_once_more_and_answers()
    {
        CancellationToken cancellationToken = TestContext.Current.CancellationToken;
        await using AcmeDbContext context = _database.NewContext();
        await context.Nonces.Where(nonce => nonce.Value == "absent").ExecuteDeleteAsync(cancellationToken);

        Assert.Equal("run 2", await RunAsync(context, run => FailFirst(run, 1205)));
    }

    [Fact]
    public async Task A_second_deadlock_is_thrown()
    {
        CancellationToken cancellationToken = TestContext.Current.CancellationToken;
        await using AcmeDbContext context = _database.NewContext();
        await context.Nonces.CountAsync(cancellationToken);

        Exception failure = await Assert.ThrowsAnyAsync<Exception>(() => RunAsync(context, _ => throw SqlFailures.WithNumber(1205)));

        Assert.True(DatabaseFailure.IsDeadlockVictim(failure));
    }

    [Theory]
    [InlineData(1222)]
    [InlineData(-2)]
    [InlineData(2627)]
    public async Task Any_other_failure_is_not_retried(int number)
    {
        CancellationToken cancellationToken = TestContext.Current.CancellationToken;
        await using AcmeDbContext context = _database.NewContext();
        await context.Nonces.CountAsync(cancellationToken);

        SqlException failure = await Assert.ThrowsAsync<SqlException>(() => RunAsync(context, run => FailFirst(run, number)));

        Assert.Equal(number, failure.Number);
    }

    [Fact]
    public async Task A_save_chosen_as_a_deadlock_victim_is_not_retried()
    {
        CancellationToken cancellationToken = TestContext.Current.CancellationToken;
        await using AcmeDbContext context = _database.NewContext();
        context.Nonces.Add(NewNonce("saved", 0));
        await context.SaveChangesAsync(cancellationToken);

        await Assert.ThrowsAsync<SqlException>(() => RunAsync(context, run => FailFirst(run, 1205)));
    }

    [Fact]
    public async Task A_read_inside_a_transaction_chosen_as_a_deadlock_victim_is_not_retried()
    {
        CancellationToken cancellationToken = TestContext.Current.CancellationToken;
        await using AcmeDbContext context = _database.NewContext();
        await using IDbContextTransaction transaction = await context.Database.BeginTransactionAsync(cancellationToken);
        await context.Nonces.CountAsync(cancellationToken);

        await Assert.ThrowsAsync<SqlException>(() => RunAsync(context, run => FailFirst(run, 1205)));
    }

    [Fact]
    public void A_synchronous_read_chosen_as_a_deadlock_victim_is_run_once_more_and_answers()
    {
        using AcmeDbContext context = _database.NewContext();
        _ = context.Nonces.Count();
        int runs = 0;

        string answer = context.Database.CreateExecutionStrategy().Execute(
            0,
            (_, _) => FailFirst(++runs, 1205),
            verifySucceeded: null);

        Assert.Equal("run 2", answer);
    }

    [Fact]
    public void A_synchronous_save_chosen_as_a_deadlock_victim_is_not_retried()
    {
        using AcmeDbContext context = _database.NewContext();
        context.Nonces.Add(NewNonce("saved", 0));
        context.SaveChanges();
        int runs = 0;

        Assert.Throws<SqlException>(() => context.Database.CreateExecutionStrategy().Execute(
            0,
            (_, _) => FailFirst(++runs, 1205),
            verifySucceeded: null));
        Assert.Equal(1, runs);
    }

    [Theory]
    [InlineData(CommandSource.LinqQuery, true)]
    [InlineData(CommandSource.ExecuteUpdate, true)]
    [InlineData(CommandSource.ExecuteDelete, true)]
    [InlineData(CommandSource.SaveChanges, false)]
    [InlineData(CommandSource.ExecuteSqlRaw, false)]
    [InlineData(CommandSource.FromSqlQuery, false)]
    [InlineData(CommandSource.Migrations, false)]
    public void Only_a_query_and_a_single_conditional_write_outside_a_transaction_are_retried(CommandSource source, bool retried)
    {
        using SqliteConnection connection = new("Data Source=:memory:");
        connection.Open();
        using SqliteCommand alone = connection.CreateCommand();
        using SqliteTransaction transaction = connection.BeginTransaction();
        using SqliteCommand inTransaction = connection.CreateCommand();
        inTransaction.Transaction = transaction;

        Assert.Equal(retried, DeadlockRetryInterceptor.Retries(source, alone));
        Assert.False(DeadlockRetryInterceptor.Retries(source, inTransaction));
    }

    [Fact]
    public async Task What_the_strategy_the_interceptor_and_the_context_are_called_without_is_the_caller_s_error_refused()
    {
        await using AcmeDbContext context = _database.NewContext();
        IExecutionStrategy strategy = context.Database.CreateExecutionStrategy();
        await using ConfiguredByEntityFramework configured = new(_database.Options());
        using SqliteConnection connection = new("Data Source=:memory:");
        using SqliteCommand command = connection.CreateCommand();

        Assert.Throws<ArgumentNullException>(
            () => strategy.Execute<int, string>(0, null!, verifySucceeded: null));
        await Assert.ThrowsAsync<ArgumentNullException>(
            () => strategy.ExecuteAsync<int, string>(0, null!, verifySucceeded: null, TestContext.Current.CancellationToken));
        Assert.Throws<ArgumentNullException>(
            () => DeadlockRetryInterceptor.Retries(CommandSource.LinqQuery, null!));
        Assert.Throws<ArgumentNullException>(
            () => DeadlockRetryInterceptor.Instance.CommandInitialized(null!, command));
        Assert.Throws<ArgumentNullException>(
            () => configured.Configure(null!));
    }

    /// <summary>A context whose configuration step is called the way Entity Framework Core calls it.</summary>
    private sealed class ConfiguredByEntityFramework(DbContextOptions<AcmeDbContext> options) : AcmeDbContext(options)
    {
        public void Configure(DbContextOptionsBuilder optionsBuilder) => OnConfiguring(optionsBuilder);
    }

    [Fact]
    public async Task Reads_and_writes_answer_as_before_through_the_strategy()
    {
        CancellationToken cancellationToken = TestContext.Current.CancellationToken;
        await using AcmeDbContext context = _database.NewContext();
        context.Nonces.AddRange(NewNonce("kept", 0), NewNonce("deleted", 1));
        await context.SaveChangesAsync(cancellationToken);

        int deleted = await context.Nonces.Where(nonce => nonce.Value == "deleted").ExecuteDeleteAsync(cancellationToken);
        List<string> left = await context.Nonces.Select(nonce => nonce.Value).ToListAsync(cancellationToken);

        Assert.Equal(1, deleted);
        Assert.Equal(["kept"], left);
    }
}
