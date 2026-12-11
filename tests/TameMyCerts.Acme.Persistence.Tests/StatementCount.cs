using System.Data.Common;
using Microsoft.EntityFrameworkCore.Diagnostics;

namespace TameMyCerts.Acme.Persistence.Tests;

/// <summary>
/// Counts the statements a context sends, queries and writes alike, for a test that pins a
/// store method sending none, or no second one, when it has nothing to ask for.
/// </summary>
public sealed class StatementCount : DbCommandInterceptor
{
    public int Sent { get; private set; }

    public override ValueTask<InterceptionResult<DbDataReader>> ReaderExecutingAsync(
        DbCommand command,
        CommandEventData eventData,
        InterceptionResult<DbDataReader> result,
        CancellationToken cancellationToken = default)
    {
        Sent++;

        return base.ReaderExecutingAsync(command, eventData, result, cancellationToken);
    }

    public override ValueTask<InterceptionResult<int>> NonQueryExecutingAsync(
        DbCommand command,
        CommandEventData eventData,
        InterceptionResult<int> result,
        CancellationToken cancellationToken = default)
    {
        Sent++;

        return base.NonQueryExecutingAsync(command, eventData, result, cancellationToken);
    }
}
