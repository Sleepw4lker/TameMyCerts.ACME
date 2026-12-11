using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Storage;

namespace TameMyCerts.Acme.Persistence.SqlServer;

/// <summary>
/// Runs an operation whose statement was chosen as a deadlock victim once more, when
/// <see cref="DeadlockRetryInterceptor"/> noted the statement as one a second run cannot apply twice;
/// every other failure, and a second deadlock, is thrown as it is (ADR 0119).
/// </summary>
/// <remarks>
/// <para>
/// It is an execution strategy so that EF Core buffers a query's rows inside the operation: a query
/// is usually chosen as the victim while its rows are being read, after the statement has started,
/// and only a run that reads them all before it returns can be run again whole. That is what
/// <see cref="RetriesOnFailure"/> asks of EF Core, and all it asks.
/// </para>
/// <para>
/// It is deliberately not one of EF Core's retrying strategies. Those retry every failure they call
/// transient, a save among them, several times, and refuse a transaction the code begins itself,
/// which the Order store does. This one retries one failure, once, and leaves transactions alone: a
/// statement inside one is never noted as retriable.
/// </para>
/// </remarks>
/// <param name="dependencies">The context the operations run on.</param>
public sealed class DeadlockRetryExecutionStrategy(ExecutionStrategyDependencies dependencies) : IExecutionStrategy
{
    /// <inheritdoc/>
    /// <remarks>True, so that a query's rows are read inside the operation it may run again.</remarks>
    public bool RetriesOnFailure => true;

    /// <inheritdoc/>
    public TResult Execute<TState, TResult>(
        TState state,
        Func<DbContext, TState, TResult> operation,
        Func<DbContext, TState, ExecutionResult<TResult>>? verifySucceeded)
    {
        ArgumentNullException.ThrowIfNull(operation);

        DbContext context = dependencies.CurrentContext.Context;

        try
        {
            return operation(context, state);
        }
        catch (Exception exception) when (RunsOnceMore(context, exception))
        {
            return operation(context, state);
        }
    }

    /// <inheritdoc/>
    public async Task<TResult> ExecuteAsync<TState, TResult>(
        TState state,
        Func<DbContext, TState, CancellationToken, Task<TResult>> operation,
        Func<DbContext, TState, CancellationToken, Task<ExecutionResult<TResult>>>? verifySucceeded,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(operation);

        DbContext context = dependencies.CurrentContext.Context;

        try
        {
            // Stryker disable once Boolean: no synchronization context here, so ConfigureAwait(true) is equivalent
            return await operation(context, state, cancellationToken).ConfigureAwait(false);
        }
        catch (Exception exception) when (RunsOnceMore(context, exception))
        {
            // Stryker disable once Boolean: no synchronization context here, so ConfigureAwait(true) is equivalent
            return await operation(context, state, cancellationToken).ConfigureAwait(false);
        }
    }

    private static bool RunsOnceMore(DbContext context, Exception exception) =>
        DatabaseFailure.IsDeadlockVictim(exception) && ((AcmeDbContext)context).LastStatementRetriesOnDeadlock;
}
