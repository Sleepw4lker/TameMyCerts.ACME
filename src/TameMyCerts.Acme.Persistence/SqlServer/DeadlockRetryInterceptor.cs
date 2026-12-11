using System.Data.Common;
using Microsoft.EntityFrameworkCore.Diagnostics;

namespace TameMyCerts.Acme.Persistence.SqlServer;

/// <summary>
/// Notes on the context, for each statement it is about to run, whether a deadlock victim's run of it
/// may be run once more: a query, or a single conditional statement written with
/// <c>ExecuteUpdate</c> or <c>ExecuteDelete</c>, outside a transaction (ADR 0119).
/// <see cref="DeadlockRetryExecutionStrategy"/> asks the note when a deadlock ends an operation.
/// </summary>
/// <remarks>
/// SQL Server rolls a deadlock victim's statement back whole before it reports error 1205, so outside
/// a transaction nothing of the first run is left, and the second run is the only one that applies.
/// Inside a transaction the deadlock rolled back the statements before it as well, which only the
/// code that began the transaction can run again; a save can be several statements in a transaction
/// of its own; and a statement written in SQL, or a migration, is whatever its author wrote. None of
/// those is retried.
/// </remarks>
public sealed class DeadlockRetryInterceptor : DbCommandInterceptor
{
    private DeadlockRetryInterceptor()
    {
    }

    /// <summary>The one instance every context uses: it holds no state of its own.</summary>
    public static DeadlockRetryInterceptor Instance { get; } = new();

    /// <summary>Whether a deadlock victim's statement of this kind is run once more.</summary>
    public static bool Retries(CommandSource source, DbCommand command)
    {
        ArgumentNullException.ThrowIfNull(command);

        return command.Transaction is null
            && source is CommandSource.LinqQuery or CommandSource.ExecuteUpdate or CommandSource.ExecuteDelete;
    }

    /// <inheritdoc/>
    /// <remarks>Every statement is initialized here, whichever way it is then run.</remarks>
    public override DbCommand CommandInitialized(CommandEndEventData eventData, DbCommand result)
    {
        ArgumentNullException.ThrowIfNull(eventData);

        ((AcmeDbContext)eventData.Context!).LastStatementRetriesOnDeadlock = Retries(eventData.CommandSource, result);

        return result;
    }
}
