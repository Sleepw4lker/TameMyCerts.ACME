namespace TameMyCerts.Acme.Domain.BackgroundWork;

/// <summary>
/// The single explicitly-invokable background operation.
/// </summary>
/// <remarks>
/// Background work is exposed this way so that a test can drive it deterministically instead of
/// waiting on a timer. That is a design constraint on the hosted service, not a testing trick: the
/// hosted service does nothing but call <see cref="RunOnceAsync"/> on a schedule.
/// </remarks>
public interface IBackgroundCycle
{
    /// <summary>Runs every registered work unit once, in turn, and reports how each fared.</summary>
    /// <exception cref="OperationCanceledException">Cancellation was requested. It is not reported as a unit's failure.</exception>
    Task<BackgroundCycleReport> RunOnceAsync(CancellationToken cancellationToken);
}
