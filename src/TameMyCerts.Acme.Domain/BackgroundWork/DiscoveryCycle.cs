using Microsoft.Extensions.Logging;
using TameMyCerts.Acme.Domain.Auditing;

namespace TameMyCerts.Acme.Domain.BackgroundWork;

/// <summary>
/// Runs every registered <see cref="IDiscoveryWorkUnit"/> once, side by side.
/// </summary>
/// <remarks>
/// <para>
/// These units make calls to a directory and to Certification Authorities that can take far
/// longer than Validation may wait (the read of the directory and each probe call are given a
/// minute before they count as not answered), which is why they are not part of
/// <see cref="BackgroundCycle"/>: Validation must never wait behind a domain controller or a
/// Certification Authority that is switched off or hung (ADR 0005).
/// The units do not depend on one another and run side by side, but the cycle ends with the
/// slowest of them, so a slow directory read delays the next probe round by up to that minute,
/// and the other way round.
/// </para>
/// <para>
/// A unit that throws is recorded and the others finish; the next cycle retries it. Cancellation
/// is not a failure and propagates. Each unit runs under a correlation identifier of its own.
/// The units are singletons and keep no database context, so they need no scope of their own.
/// Each outcome is recorded in <see cref="WorkUnitHealth"/>, which reports a unit that keeps
/// failing to readiness.
/// </para>
/// </remarks>
public sealed partial class DiscoveryCycle(
    IEnumerable<IDiscoveryWorkUnit> workUnits,
    CorrelationContext correlation,
    WorkUnitHealth health,
    ILogger<DiscoveryCycle> logger) : IDiscoveryCycle
{
    /// <summary>The name <see cref="WorkUnitHealth"/> records this cycle's units under.</summary>
    public const string CycleName = "discovery";

    /// <inheritdoc/>
    public async Task<BackgroundCycleReport> RunOnceAsync(CancellationToken cancellationToken)
    {
        cancellationToken.ThrowIfCancellationRequested();

        // Stryker disable once Boolean: no synchronization context here, so ConfigureAwait(true) is equivalent
        BackgroundWorkUnitOutcome[] outcomes = await Task.WhenAll(
            workUnits.Select(workUnit => RunUnitAsync(workUnit, cancellationToken))).ConfigureAwait(false);

        return new BackgroundCycleReport(outcomes);
    }

    private async Task<BackgroundWorkUnitOutcome> RunUnitAsync(IDiscoveryWorkUnit workUnit, CancellationToken cancellationToken)
    {
        // Yielded first so that every unit starts on its own, whatever the one before it does
        // before its first await.
        await Task.Yield();

        using IDisposable scope = correlation.Begin(CorrelationContext.NewIdentifier());
        BackgroundWorkUnitOutcome outcome;

        try
        {
            // Stryker disable once Boolean: no synchronization context here, so ConfigureAwait(true) is equivalent
            BackgroundWorkUnitRun run = await workUnit.RunAsync(cancellationToken).ConfigureAwait(false);
            outcome = new BackgroundWorkUnitOutcome(workUnit.Name, run is BackgroundWorkUnitRun.Ran, Failure: null);
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
        {
            throw;
        }
        catch (Exception exception)
        {
            LogWorkUnitFailed(logger, exception, workUnit.Name);
            outcome = new BackgroundWorkUnitOutcome(workUnit.Name, Ran: true, exception.Message);
        }

        health.Record(CycleName, outcome);

        return outcome;
    }

    [LoggerMessage(Level = LogLevel.Error, Message = "Discovery work unit {WorkUnit} failed.")]
    private static partial void LogWorkUnitFailed(ILogger logger, Exception exception, string workUnit);
}
