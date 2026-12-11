namespace TameMyCerts.Acme.Server.Hosting;

/// <summary>
/// Decides when the discovery cycle runs: at once, then on every tick of a fixed granularity.
/// </summary>
/// <remarks>
/// <para>
/// The discovery refresh and the probes keep schedules of their own, counted from their last
/// attempt (<c>Acme:Discovery:RefreshInterval</c>,
/// <c>Acme:Health:CertificationAuthorityProbeInterval</c>), so a tick that finds nothing due costs
/// nothing. The tick only has to be finer than the shortest of them for an interval to be kept
/// closely. There is no wake: a finalization whose Request Agent Certificate could not sign asks
/// for the discovery refresh at the next tick, and nothing else a client does makes discovery due.
/// </para>
/// <para>
/// Cycles never overlap: one runs to completion before the next is considered, and ticks that fell
/// due meanwhile count once. A cycle held by a domain controller or a Certification Authority that
/// does not answer delays only the next discovery cycle, never the background cycle, and for no
/// longer than the deadline of the directory read and of the probe calls (ADR 0005); the Readiness
/// Report says so if rounds stop completing all the same.
/// </para>
/// </remarks>
public sealed class DiscoveryCycleScheduler(TimeProvider timeProvider)
{
    /// <summary>The time between ticks.</summary>
    public static readonly TimeSpan TickInterval = TimeSpan.FromSeconds(15);

    /// <summary>Runs <paramref name="cycle"/> until <paramref name="stoppingToken"/> is cancelled.</summary>
    /// <exception cref="OperationCanceledException">The token was cancelled while waiting for the next cycle.</exception>
    public async Task RunAsync(Func<CancellationToken, Task> cycle, CancellationToken stoppingToken)
    {
        using PeriodicTimer timer = new(TickInterval, timeProvider);

        // At once, like the background cycle: the first probe is what readiness waits for.
        // Stryker disable once Boolean: no synchronization context here, so ConfigureAwait(true) is equivalent
        await cycle(stoppingToken).ConfigureAwait(false);

        while (true)
        {
            // Stryker disable once Boolean: no synchronization context here, so ConfigureAwait(true) is equivalent
            await timer.WaitForNextTickAsync(stoppingToken).ConfigureAwait(false);
            // Stryker disable once Boolean: no synchronization context here, so ConfigureAwait(true) is equivalent
            await cycle(stoppingToken).ConfigureAwait(false);
        }
    }
}
