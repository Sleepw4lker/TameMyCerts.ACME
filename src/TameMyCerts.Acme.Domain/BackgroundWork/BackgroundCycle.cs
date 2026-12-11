using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using TameMyCerts.Acme.Domain.Administration;
using TameMyCerts.Acme.Domain.Auditing;

namespace TameMyCerts.Acme.Domain.BackgroundWork;

/// <summary>
/// Runs every registered <see cref="IBackgroundWorkUnit"/> once.
/// </summary>
/// <remarks>
/// <para>
/// A unit that throws is recorded and the cycle continues: one broken sweep must not stop the
/// others, and the next cycle will retry it. Cancellation is not a failure and propagates.
/// Each unit runs under a correlation identifier of its own, since it has no request to borrow
/// one from, and what it writes to either sink is tied together by it. Each outcome is recorded
/// in <see cref="WorkUnitHealth"/>, which reports a unit that keeps failing to readiness. A failure
/// on a busy database is counted by <see cref="DatabaseBusyMonitor"/> as well, towards Admin Event
/// 6206, as it is for requests and Validation attempts (ADR 0119).
/// </para>
/// <para>
/// Each unit is resolved in a dependency injection scope of its own, and so works on its own
/// database context and change tracker. A save that fails leaves the unit's modified entities
/// tracked; on a context shared across the cycle, every later unit's save would send them again.
/// </para>
/// <para>
/// A <see cref="IFarmExclusiveWorkUnit"/> runs only while this node holds its lock, which
/// <see cref="IWorkUnitLock"/> takes in the database every node of a farm shares, and is recorded
/// as not due in a cycle another node holds it. A lock that cannot be asked for is the unit's
/// failure, as the database it would have worked on is.
/// </para>
/// </remarks>
public sealed partial class BackgroundCycle(
    IServiceScopeFactory scopeFactory,
    CorrelationContext correlation,
    WorkUnitHealth health,
    DatabaseBusyMonitor databaseBusy,
    ILogger<BackgroundCycle> logger) : IBackgroundCycle
{
    /// <summary>The name <see cref="WorkUnitHealth"/> records this cycle's units under.</summary>
    public const string CycleName = "background";

    /// <inheritdoc/>
    public async Task<BackgroundCycleReport> RunOnceAsync(CancellationToken cancellationToken)
    {
        List<BackgroundWorkUnitOutcome> outcomes = [];

        int count;
        using (IServiceScope enumeration = scopeFactory.CreateScope())
        {
            count = enumeration.ServiceProvider.GetServices<IBackgroundWorkUnit>().Count();
        }

        for (int index = 0; index < count; index++)
        {
            cancellationToken.ThrowIfCancellationRequested();

            using IServiceScope unitScope = scopeFactory.CreateScope();
            IBackgroundWorkUnit workUnit = unitScope.ServiceProvider.GetServices<IBackgroundWorkUnit>().ElementAt(index);

            using IDisposable scope = correlation.Begin(CorrelationContext.NewIdentifier());
            BackgroundWorkUnitOutcome outcome;

            try
            {
                // Stryker disable once Boolean: no synchronization context here, so ConfigureAwait(true) is equivalent
                BackgroundWorkUnitRun run = workUnit is IFarmExclusiveWorkUnit exclusive
                    ? await RunExclusiveAsync(exclusive, unitScope.ServiceProvider.GetRequiredService<IWorkUnitLock>(), cancellationToken).ConfigureAwait(false)
                    : await workUnit.RunAsync(cancellationToken).ConfigureAwait(false);
                outcome = new BackgroundWorkUnitOutcome(workUnit.Name, run is BackgroundWorkUnitRun.Ran, Failure: null);
            }
            catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
            {
                throw;
            }
            catch (Exception exception)
            {
                LogWorkUnitFailed(logger, exception, workUnit.Name);
                databaseBusy.Record(exception);
                outcome = new BackgroundWorkUnitOutcome(workUnit.Name, Ran: true, exception.Message);
            }

            health.Record(CycleName, outcome);
            outcomes.Add(outcome);
        }

        return new BackgroundCycleReport(outcomes);
    }

    /// <summary>
    /// Runs the unit under its lock, or sits the cycle out when another node of the farm holds it:
    /// that node is doing the work.
    /// </summary>
    private static async Task<BackgroundWorkUnitRun> RunExclusiveAsync(
        IFarmExclusiveWorkUnit workUnit,
        IWorkUnitLock workUnitLock,
        CancellationToken cancellationToken)
    {
        // Stryker disable once Boolean: no synchronization context here, so ConfigureAwait(true) is equivalent
        IAsyncDisposable? held = await workUnitLock
            .TryAcquireAsync(IFarmExclusiveWorkUnit.LockResourcePrefix + workUnit.Name, cancellationToken)
            .ConfigureAwait(false);

        if (held is null)
        {
            return BackgroundWorkUnitRun.NotDue;
        }

        // Stryker disable once Boolean: no synchronization context here, so ConfigureAwait(true) is equivalent
        await using (held.ConfigureAwait(false))
        {
            // Stryker disable once Boolean: no synchronization context here, so ConfigureAwait(true) is equivalent
            return await workUnit.RunAsync(cancellationToken).ConfigureAwait(false);
        }
    }

    [LoggerMessage(Level = LogLevel.Error, Message = "Background work unit {WorkUnit} failed.")]
    private static partial void LogWorkUnitFailed(ILogger logger, Exception exception, string workUnit);
}
