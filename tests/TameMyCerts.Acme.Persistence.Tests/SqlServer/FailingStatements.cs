using System.Data.Common;
using Microsoft.EntityFrameworkCore.Diagnostics;
using TameMyCerts.Acme.Validation.Tests;

namespace TameMyCerts.Acme.Persistence.Tests.SqlServer;

/// <summary>
/// Makes the next statements a context sends fail with a SQL Server error, as the server would
/// answer them, after Entity Framework Core has started them: so that EF Core logs each as a failed
/// statement and the execution strategy sees the failure as it would see the server's.
/// </summary>
public sealed class FailingStatements : DbCommandInterceptor
{
    private int _number;
    private int _left;

    /// <summary>Fails the next <paramref name="times"/> statements with error <paramref name="number"/>.</summary>
    public void Fail(int number, int times)
    {
        _number = number;
        _left = times;
    }

    public override InterceptionResult<DbDataReader> ReaderExecuting(
        DbCommand command,
        CommandEventData eventData,
        InterceptionResult<DbDataReader> result)
    {
        FailIfDue();

        return result;
    }

    public override ValueTask<InterceptionResult<DbDataReader>> ReaderExecutingAsync(
        DbCommand command,
        CommandEventData eventData,
        InterceptionResult<DbDataReader> result,
        CancellationToken cancellationToken = default)
    {
        FailIfDue();

        return ValueTask.FromResult(result);
    }

    public override InterceptionResult<int> NonQueryExecuting(
        DbCommand command,
        CommandEventData eventData,
        InterceptionResult<int> result)
    {
        FailIfDue();

        return result;
    }

    public override ValueTask<InterceptionResult<int>> NonQueryExecutingAsync(
        DbCommand command,
        CommandEventData eventData,
        InterceptionResult<int> result,
        CancellationToken cancellationToken = default)
    {
        FailIfDue();

        return ValueTask.FromResult(result);
    }

    private void FailIfDue()
    {
        if (_left > 0)
        {
            _left--;

            throw SqlFailures.WithNumber(_number);
        }
    }
}
