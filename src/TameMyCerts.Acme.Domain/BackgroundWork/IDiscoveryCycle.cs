namespace TameMyCerts.Acme.Domain.BackgroundWork;

/// <summary>
/// The second explicitly-invokable background operation: the discovery cycle (ADR 0005).
/// </summary>
/// <remarks>
/// Like <see cref="IBackgroundCycle"/>, exposed so that a test can drive it deterministically. The
/// hosted service does nothing but call <see cref="RunOnceAsync"/> on a schedule of its own.
/// </remarks>
public interface IDiscoveryCycle
{
    /// <summary>Runs every registered <see cref="IDiscoveryWorkUnit"/> once, side by side, and reports how each fared.</summary>
    /// <exception cref="OperationCanceledException">Cancellation was requested. It is not reported as a unit's failure.</exception>
    Task<BackgroundCycleReport> RunOnceAsync(CancellationToken cancellationToken);
}
