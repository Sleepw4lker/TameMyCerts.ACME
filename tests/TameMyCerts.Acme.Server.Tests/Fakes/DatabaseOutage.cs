using System.Data.Common;
using Microsoft.EntityFrameworkCore.Diagnostics;

namespace TameMyCerts.Acme.Server.Tests.Fakes;

/// <summary>
/// A database that is down for a while and then comes back: every statement fails while
/// <see cref="IsDown"/> is set, the way one sent to a SQL Server that is not accepting connections
/// does, and runs again once it is cleared.
/// </summary>
public sealed class DatabaseOutage : DbCommandInterceptor
{
    public bool IsDown { get; set; }

    public override InterceptionResult<DbDataReader> ReaderExecuting(
        DbCommand command, CommandEventData eventData, InterceptionResult<DbDataReader> result) =>
        FailWhileDown(result);

    public override ValueTask<InterceptionResult<DbDataReader>> ReaderExecutingAsync(
        DbCommand command, CommandEventData eventData, InterceptionResult<DbDataReader> result, CancellationToken cancellationToken = default) =>
        ValueTask.FromResult(FailWhileDown(result));

    public override InterceptionResult<int> NonQueryExecuting(
        DbCommand command, CommandEventData eventData, InterceptionResult<int> result) =>
        FailWhileDown(result);

    public override ValueTask<InterceptionResult<int>> NonQueryExecutingAsync(
        DbCommand command, CommandEventData eventData, InterceptionResult<int> result, CancellationToken cancellationToken = default) =>
        ValueTask.FromResult(FailWhileDown(result));

    public override InterceptionResult<object> ScalarExecuting(
        DbCommand command, CommandEventData eventData, InterceptionResult<object> result) =>
        FailWhileDown(result);

    public override ValueTask<InterceptionResult<object>> ScalarExecutingAsync(
        DbCommand command, CommandEventData eventData, InterceptionResult<object> result, CancellationToken cancellationToken = default) =>
        ValueTask.FromResult(FailWhileDown(result));

    private T FailWhileDown<T>(T result) =>
        IsDown ? throw new InvalidOperationException("The database is unreachable.") : result;
}
