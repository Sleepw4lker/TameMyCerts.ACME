using TameMyCerts.Acme.Domain.BackgroundWork;
using TameMyCerts.Acme.Validation;

namespace TameMyCerts.Acme.Server.Administration;

/// <summary>
/// Measures the egress aggregator's window every background cycle, so that a condition whose
/// attempts have stopped altogether is cleared as nothing measured once a full window holds none
/// of them (ADR 0009).
/// </summary>
/// <remarks>
/// Validation that has stopped makes no attempt that could measure the window, so the cycle does
/// it. The monitor never throws.
/// </remarks>
public sealed class ValidationEgressWorkUnit(ValidationEgressMonitor monitor) : IBackgroundWorkUnit
{
    /// <inheritdoc/>
    public string Name => "Validation egress";

    /// <inheritdoc/>
    public Task<BackgroundWorkUnitRun> RunAsync(CancellationToken cancellationToken)
    {
        monitor.Measure();

        return Task.FromResult(BackgroundWorkUnitRun.Ran);
    }
}
