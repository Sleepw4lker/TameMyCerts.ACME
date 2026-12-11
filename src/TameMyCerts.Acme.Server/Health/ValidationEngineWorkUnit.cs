using TameMyCerts.Acme.Domain.BackgroundWork;

namespace TameMyCerts.Acme.Server.Health;

/// <summary>
/// Measures the Validation queue every background cycle (<see cref="ValidationEngineCheck"/>): the
/// background cycle is a loop of its own, so it still runs when the Validation engine's has stalled.
/// </summary>
public sealed class ValidationEngineWorkUnit(ValidationEngineCheck check) : IBackgroundWorkUnit
{
    /// <inheritdoc/>
    public string Name => "Validation engine watchdog";

    /// <inheritdoc/>
    public async Task<BackgroundWorkUnitRun> RunAsync(CancellationToken cancellationToken)
    {
        // Stryker disable once Boolean: no synchronization context here, so ConfigureAwait(true) is equivalent
        await check.MeasureAsync(cancellationToken).ConfigureAwait(false);

        return BackgroundWorkUnitRun.Ran;
    }
}
