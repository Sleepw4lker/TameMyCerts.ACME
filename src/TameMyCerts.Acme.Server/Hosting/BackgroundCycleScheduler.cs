using System.Diagnostics.CodeAnalysis;

namespace TameMyCerts.Acme.Server.Hosting;

/// <summary>
/// Decides when the background cycle runs: after a random delay of up to one interval, then on
/// every tick of the interval from there.
/// </summary>
/// <remarks>
/// Cycles never overlap: one runs to completion before the next is considered, and a tick that
/// arrives while a cycle runs starts one more after it. The scheduler only decides when; what a
/// cycle does lives in the delegate it is given. Validation is not part of the cycle: it runs in a
/// loop of its own, which a client's answer wakes (ADR 0005).
/// </remarks>
/// <param name="timeProvider">The clock the delay and the interval are measured on.</param>
/// <param name="random">Draws the first cycle's delay; <see cref="Random.Shared"/> in a deployment.</param>
public sealed class BackgroundCycleScheduler(TimeProvider timeProvider, Random random)
{
    /// <summary>Runs <paramref name="cycle"/> until <paramref name="stoppingToken"/> is cancelled.</summary>
    /// <exception cref="OperationCanceledException">The token was cancelled while waiting for the next cycle.</exception>
    [SuppressMessage("Security", "CA5394:Do not use insecure randomness", Justification =
        "The random delay only spreads the first cycle of the nodes of a farm started together (ADR 0005); nothing " +
        "depends on it being unpredictable, and the maintenance units are under a database lock either way.")]
    public async Task RunAsync(TimeSpan interval, Func<CancellationToken, Task> cycle, CancellationToken stoppingToken)
    {
        // The nodes of a farm are started together, by a deployment or a recycle; without the delay
        // every one would run its cycles in the same second, for good. The maintenance units are
        // under a lock either way (ADR 0005), but nodes whose ticks drift apart rarely ask for it
        // at once. The timer starts after the delay, so that the ticks keep the phase it gave.
        // The database is measured, and readiness first reported, at most an interval later than
        // at once: before the first measurement nothing is refused (ADR 0021).
        // Stryker disable once Boolean: no synchronization context here, so ConfigureAwait(true) is equivalent
        await Task.Delay(interval * random.NextDouble(), timeProvider, stoppingToken).ConfigureAwait(false);

        using PeriodicTimer timer = new(interval, timeProvider);

        // Stryker disable once Boolean: no synchronization context here, so ConfigureAwait(true) is equivalent
        await cycle(stoppingToken).ConfigureAwait(false);

        while (true)
        {
            // The timer is never disposed while this runs, so a tick that returns is a tick; a stop
            // request throws instead.
            // Stryker disable once Boolean: no synchronization context here, so ConfigureAwait(true) is equivalent
            await timer.WaitForNextTickAsync(stoppingToken).ConfigureAwait(false);

            // Stryker disable once Boolean: no synchronization context here, so ConfigureAwait(true) is equivalent
            await cycle(stoppingToken).ConfigureAwait(false);
        }
    }
}
