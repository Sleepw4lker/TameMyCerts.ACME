using Microsoft.Extensions.Options;
using TameMyCerts.Acme.Domain.BackgroundWork;
using TameMyCerts.Acme.Persistence.Capacity;

namespace TameMyCerts.Acme.Server.Capacity;

/// <summary>
/// Measures the database once a cycle and records it against the configured limit (ADR 0021).
/// Runs after the retention sweep, so that the number is what the sweep left.
/// </summary>
/// <remarks>
/// A measurement that fails — the database unreachable, say — fails this unit and nothing else
/// in the cycle; the last measurement stands until one succeeds, and the failure is recorded for
/// the readiness report, which has no other way to know the database is out of reach. The options
/// are read each time, so a limit changed in configuration is measured against at the next cycle.
/// </remarks>
public sealed class DatabaseCapacityWorkUnit(
    IDatabaseSizeProbe probe,
    DatabaseCapacityMonitor monitor,
    IOptionsMonitor<DatabaseCapacityOptions> options,
    TimeProvider clock) : IBackgroundWorkUnit
{
    /// <inheritdoc/>
    public string Name => "Database capacity";

    /// <inheritdoc/>
    public async Task<BackgroundWorkUnitRun> RunAsync(CancellationToken cancellationToken)
    {
        DatabaseSize size;

        try
        {
            // Stryker disable once Boolean: no synchronization context here, so ConfigureAwait(true) is equivalent
            size = await probe.MeasureAsync(cancellationToken).ConfigureAwait(false);
        }
        catch (Exception exception) when (exception is not OperationCanceledException)
        {
            monitor.RecordFailure(clock.GetUtcNow(), exception.Message);

            throw;
        }

        DatabaseCapacityOptions limit = options.CurrentValue;

        monitor.Record(new DatabaseCapacity(size, limit.SizeLimitBytes, limit.WarningFraction, clock.GetUtcNow().UtcDateTime));

        return BackgroundWorkUnitRun.Ran;
    }
}
