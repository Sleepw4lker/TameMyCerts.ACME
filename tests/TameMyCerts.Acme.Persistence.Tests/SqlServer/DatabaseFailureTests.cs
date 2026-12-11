using System.Globalization;
using TameMyCerts.Acme.Persistence.SqlServer;
using TameMyCerts.Acme.Validation.Tests;

namespace TameMyCerts.Acme.Persistence.Tests.SqlServer;

/// <summary>
/// A busy database (a deadlock victim, a lock or command timeout, a full connection pool) is told
/// from one that cannot be reached and from one that answered with an error of its own, wherever the
/// failure sits in what was thrown (ADR 0119). The SQL Server tier provokes each for real
/// (<see cref="DatabaseFailureOnSqlServerTests"/>); these pin the classification on what SqlClient
/// throws.
/// </summary>
public sealed class DatabaseFailureTests
{
    /// <summary>What SqlClient says, in English, when no pooled connection came free within the connect timeout.</summary>
    public const string PoolTimeoutMessage =
        "Timeout expired.  The timeout period elapsed prior to obtaining a connection from the pool.  " +
        "This may have occurred because all pooled connections were in use and max pool size was reached.";

    [Theory]
    [InlineData(1205, "chosen as a deadlock victim (SQL Server error 1205)")]
    [InlineData(1222, "a lock request timed out (SQL Server error 1222)")]
    [InlineData(-2, "a command ran past its command timeout")]
    public void A_deadlock_victim_and_a_lock_or_command_timeout_are_a_busy_database_wherever_they_sit(int number, string reason)
    {
        Exception bare = SqlFailures.WithNumber(number);
        Exception wrapped = new InvalidOperationException("outer", new InvalidOperationException("middle", SqlFailures.WithNumber(number)));
        Exception aggregated = new AggregateException(new ArgumentException("unrelated"), SqlFailures.WithNumber(number));

        Assert.All([bare, wrapped, aggregated], exception =>
        {
            Assert.True(DatabaseFailure.IsBusy(exception));
            Assert.Equal(reason, DatabaseFailure.BusyReason(exception));
            Assert.False(DatabaseFailure.IsUnreachable(exception));
        });
    }

    [Fact]
    public void A_pool_with_no_connection_free_is_a_busy_database()
    {
        InvalidOperationException exhausted = new(PoolTimeoutMessage);

        Assert.Equal("no connection of the pool came free within the connect timeout", DatabaseFailure.BusyReason(exhausted));
        Assert.True(DatabaseFailure.IsBusy(new InvalidOperationException("outer", exhausted)));
    }

    [Fact]
    public void A_pool_timeout_is_recognised_in_the_language_SqlClient_wrote_it_in()
    {
        CultureInfo before = CultureInfo.CurrentUICulture;

        try
        {
            CultureInfo.CurrentUICulture = new CultureInfo("de-DE");
            InvalidOperationException german = new(
                "Timeout abgelaufen. Das Zeitlimit ist vor dem Anfordern einer Verbindung aus dem Pool abgelaufen. " +
                "Möglicherweise werden alle Verbindungen im Pool bereits verwendet, und die maximale Poolgröße wurde erreicht.");

            Assert.True(DatabaseFailure.IsBusy(german));

            // Written in English by a thread of another culture, it is still a pool timeout.
            Assert.True(DatabaseFailure.IsBusy(new InvalidOperationException(PoolTimeoutMessage)));
        }
        finally
        {
            CultureInfo.CurrentUICulture = before;
        }
    }

    [Theory]
    [InlineData(2627)]
    [InlineData(547)]
    [InlineData(53)]
    [InlineData(4060)]
    public void Another_SQL_Server_error_is_not_a_busy_database(int number)
    {
        Assert.False(DatabaseFailure.IsBusy(SqlFailures.WithNumber(number)));
        Assert.Null(DatabaseFailure.BusyReason(new AggregateException(SqlFailures.WithNumber(number))));
    }

    [Fact]
    public void Of_two_reasons_one_inside_the_other_the_outer_one_is_given()
    {
        // A pool timeout that wraps a deadlock victim is reported as the failure that was thrown, the
        // pool timeout, and not as what it happens to wrap.
        InvalidOperationException exhausted = new(PoolTimeoutMessage, SqlFailures.WithNumber(1205));

        Assert.Equal("no connection of the pool came free within the connect timeout", DatabaseFailure.BusyReason(exhausted));
    }

    [Fact]
    public void Another_InvalidOperationException_is_not_a_busy_database()
    {
        Assert.False(DatabaseFailure.IsBusy(new InvalidOperationException("Sequence contains no elements.")));
    }

    [Theory]
    [InlineData(53)]
    [InlineData(-1)]
    [InlineData(10061)]
    [InlineData(4060)]
    [InlineData(40613)]
    public void A_server_that_could_not_be_reached_is_unreachable_and_not_busy(int number)
    {
        Exception aggregated = new AggregateException(new ArgumentException("unrelated"), SqlFailures.WithNumber(number));

        Assert.True(DatabaseFailure.IsUnreachable(aggregated));
        Assert.False(DatabaseFailure.IsBusy(aggregated));
    }

    [Fact]
    public void Only_a_deadlock_victim_is_one()
    {
        Assert.True(DatabaseFailure.IsDeadlockVictim(new InvalidOperationException("outer", SqlFailures.WithNumber(1205))));
        Assert.True(DatabaseFailure.IsDeadlockVictim(new AggregateException(SqlFailures.WithNumber(1205))));
        Assert.False(DatabaseFailure.IsDeadlockVictim(SqlFailures.WithNumber(1222)));
        Assert.False(DatabaseFailure.IsDeadlockVictim(new InvalidOperationException(PoolTimeoutMessage)));
    }
}
