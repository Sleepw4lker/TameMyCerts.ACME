using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Storage;
using Microsoft.Extensions.Logging;
using TameMyCerts.Acme.Domain.Nonces;

namespace TameMyCerts.Acme.Persistence.Tests.SqlServer;

/// <summary>
/// A deadlock the retry runs once more is no failure, so it leaves no Error in the Diagnostic Log:
/// Entity Framework Core's line for the failed statement is written at Information, beside the
/// statements EF Core writes there. A deadlock that is not run again (a save, a statement inside a
/// transaction, a second deadlock) and every other failure keep EF Core's Error (#1925, ADR 0119).
/// The SQL Server tier deadlocks a read for real (<see cref="DatabaseFailureOnSqlServerTests"/>).
/// </summary>
public sealed class DeadlockRetryLogTests : IDisposable
{
    private readonly TestDatabase _database = new();
    private readonly CapturedLog _log = new();
    private readonly FailingStatements _failing = new();

    public void Dispose()
    {
        _log.Dispose();
        _database.Dispose();
    }

    private AcmeDbContext NewContext() => _database.NewContext(_log, _failing);

    private async Task AddNonceAsync(string value, CancellationToken cancellationToken)
    {
        await using AcmeDbContext context = _database.NewContext();
        context.Nonces.Add(new Nonce { Value = value, ExpiresAtUtc = new DateTime(2026, 3, 1, 13, 0, 0, DateTimeKind.Utc) });
        await context.SaveChangesAsync(cancellationToken);
    }

    private void AssertNoErrorLine() =>
        Assert.DoesNotContain(_log.Lines, line => line.Level >= LogLevel.Error);

    [Fact]
    public async Task A_read_the_retry_runs_once_more_leaves_no_error_and_its_failed_statement_at_information()
    {
        CancellationToken cancellationToken = TestContext.Current.CancellationToken;
        await AddNonceAsync("kept", cancellationToken);
        await using AcmeDbContext context = NewContext();
        _failing.Fail(1205, times: 1);

        List<string> read = await context.Nonces.Select(nonce => nonce.Value).ToListAsync(cancellationToken);

        Assert.Equal(["kept"], read);
        AssertNoErrorLine();
        CapturedLogLine failed = Assert.Single(_log.FailedStatements);
        Assert.Equal(LogLevel.Information, failed.Level);
        Assert.StartsWith("Failed executing DbCommand", failed.Message, StringComparison.Ordinal);
        Assert.Contains("FROM", failed.Message, StringComparison.Ordinal);
    }

    [Fact]
    public void A_synchronous_read_the_retry_runs_once_more_leaves_no_error()
    {
        using AcmeDbContext context = NewContext();
        _failing.Fail(1205, times: 1);

        Assert.Equal(0, context.Nonces.Count());
        AssertNoErrorLine();
        Assert.Equal(LogLevel.Information, Assert.Single(_log.FailedStatements).Level);
    }

    [Fact]
    public async Task A_conditional_write_the_retry_runs_once_more_leaves_no_error()
    {
        CancellationToken cancellationToken = TestContext.Current.CancellationToken;
        await AddNonceAsync("deleted", cancellationToken);
        await using AcmeDbContext context = NewContext();
        _failing.Fail(1205, times: 1);

        int deleted = await context.Nonces.Where(nonce => nonce.Value == "deleted").ExecuteDeleteAsync(cancellationToken);

        Assert.Equal(1, deleted);
        AssertNoErrorLine();
        Assert.Equal(LogLevel.Information, Assert.Single(_log.FailedStatements).Level);
    }

    [Fact]
    public void A_synchronous_conditional_write_the_retry_runs_once_more_leaves_no_error()
    {
        using AcmeDbContext context = NewContext();
        _failing.Fail(1205, times: 1);

        Assert.Equal(0, context.Nonces.Where(nonce => nonce.Value == "absent").ExecuteDelete());
        AssertNoErrorLine();
        Assert.Equal(LogLevel.Information, Assert.Single(_log.FailedStatements).Level);
    }

    [Fact]
    public async Task A_second_deadlock_of_the_same_read_is_an_error()
    {
        CancellationToken cancellationToken = TestContext.Current.CancellationToken;
        await using AcmeDbContext context = NewContext();
        _failing.Fail(1205, times: 2);

        await Assert.ThrowsAnyAsync<Exception>(() => context.Nonces.CountAsync(cancellationToken));

        Assert.Equal([LogLevel.Information, LogLevel.Error], _log.FailedStatements.Select(line => line.Level));
    }

    [Fact]
    public async Task A_deadlocked_save_is_an_error()
    {
        CancellationToken cancellationToken = TestContext.Current.CancellationToken;
        await using AcmeDbContext context = NewContext();
        context.Nonces.Add(new Nonce { Value = "saved", ExpiresAtUtc = new DateTime(2026, 3, 1, 13, 0, 0, DateTimeKind.Utc) });
        _failing.Fail(1205, times: 1);

        await Assert.ThrowsAnyAsync<Exception>(() => context.SaveChangesAsync(cancellationToken));

        Assert.Equal(LogLevel.Error, Assert.Single(_log.FailedStatements).Level);
    }

    [Fact]
    public async Task A_deadlocked_read_inside_a_transaction_is_an_error()
    {
        CancellationToken cancellationToken = TestContext.Current.CancellationToken;
        await using AcmeDbContext context = NewContext();
        await using IDbContextTransaction transaction = await context.Database.BeginTransactionAsync(cancellationToken);
        _failing.Fail(1205, times: 1);

        await Assert.ThrowsAnyAsync<Exception>(() => context.Nonces.CountAsync(cancellationToken));

        Assert.Equal(LogLevel.Error, Assert.Single(_log.FailedStatements).Level);
    }

    [Theory]
    [InlineData(1222)]
    [InlineData(-2)]
    [InlineData(2627)]
    public async Task Any_other_failure_of_a_read_is_an_error(int number)
    {
        CancellationToken cancellationToken = TestContext.Current.CancellationToken;
        await using AcmeDbContext context = NewContext();
        _failing.Fail(number, times: 1);

        await Assert.ThrowsAnyAsync<Exception>(() => context.Nonces.CountAsync(cancellationToken));

        Assert.Equal(LogLevel.Error, Assert.Single(_log.FailedStatements).Level);
    }

    [Fact]
    public void A_synchronous_deadlocked_save_is_an_error()
    {
        using AcmeDbContext context = NewContext();
        context.Nonces.Add(new Nonce { Value = "saved", ExpiresAtUtc = new DateTime(2026, 3, 1, 13, 0, 0, DateTimeKind.Utc) });
        _failing.Fail(1205, times: 1);

        Assert.ThrowsAny<Exception>(() => context.SaveChanges());

        Assert.Equal(LogLevel.Error, Assert.Single(_log.FailedStatements).Level);
    }
}
