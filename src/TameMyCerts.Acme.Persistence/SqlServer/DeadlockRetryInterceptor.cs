using System.Data.Common;
using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Diagnostics;
using Microsoft.EntityFrameworkCore.Infrastructure;
using Microsoft.Extensions.Logging;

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
/// <para>
/// It also writes Entity Framework Core's line for a failed statement, which
/// <see cref="AcmeDbContext"/> switches off in EF Core: with the same category, event and text, at
/// Error, except for a deadlock victim the strategy is about to run once more, which is no failure
/// and is written at Information, beside the statements EF Core writes there. EF Core writes its line
/// before the failure reaches the strategy and lets no setting depend on the failure, so only a
/// line written here can tell the two apart.
/// </para>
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

    /// <inheritdoc/>
    public override void CommandFailed(DbCommand command, CommandErrorEventData eventData) => LogFailure(eventData);

    /// <inheritdoc/>
    public override Task CommandFailedAsync(DbCommand command, CommandErrorEventData eventData, CancellationToken cancellationToken = default)
    {
        LogFailure(eventData);

        return Task.CompletedTask;
    }

    /// <summary>
    /// Writes the failed statement's line as Entity Framework Core would, through EF Core's own logger
    /// for statements, lowered to Information when the strategy runs the statement once more.
    /// </summary>
    private static void LogFailure(CommandErrorEventData eventData)
    {
        ArgumentNullException.ThrowIfNull(eventData);

        var context = (AcmeDbContext)eventData.Context!;
        LogLevel level = context.RunsOnceMore(eventData.Exception) ? LogLevel.Information : eventData.LogLevel;

        context.GetService<IDiagnosticsLogger<DbLoggerCategory.Database.Command>>().Logger.Log(
            level,
            eventData.EventId,
            eventData,
            exception: null,
            static (data, _) => data.ToString());
    }
}
