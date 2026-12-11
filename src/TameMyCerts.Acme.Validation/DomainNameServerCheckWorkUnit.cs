using TameMyCerts.Acme.Domain.BackgroundWork;

namespace TameMyCerts.Acme.Validation;

/// <summary>
/// Repeats <see cref="DomainNameServerCheck"/> from the background cycle: every
/// <see cref="Interval"/> after a check that reached a finding, and every
/// <see cref="RetryInterval"/> after one that could not resolve the name servers (ADR 0009).
/// </summary>
/// <remarks>
/// <para>
/// The start and every reload of the Validation settings still run the check at once; this is what
/// runs it when neither happens. A check that failed because the domain controllers' DNS was not yet
/// answering when the ACME Server started is tried again within minutes instead of waiting for the
/// next reload, a domain controller that moved to another address is judged again within the hour,
/// and a condition that persists is reported to the flood control often enough for it to be written
/// again after its repeat interval.
/// </para>
/// <para>
/// The schedule counts from whichever check ended last, however it was started, and the unit sits
/// out a cycle while a check is still running.
/// </para>
/// </remarks>
public sealed class DomainNameServerCheckWorkUnit(DomainNameServerCheck check, TimeProvider clock) : IBackgroundWorkUnit
{
    /// <summary>How long after a check that reached a finding the next one runs.</summary>
    public static readonly TimeSpan Interval = TimeSpan.FromHours(1);

    /// <summary>How long after a check that could not resolve the name servers the next one runs.</summary>
    public static readonly TimeSpan RetryInterval = TimeSpan.FromMinutes(5);

    /// <inheritdoc/>
    public string Name => "Domain name server check";

    /// <inheritdoc/>
    public async Task<BackgroundWorkUnitRun> RunAsync(CancellationToken cancellationToken)
    {
        if (check.IsRunning
            || check.LastRun is DomainNameServerCheckRun last
            && !WorkSchedule.IsDue(last.EndedAt, clock.GetUtcNow(), last.Concluded ? Interval : RetryInterval))
        {
            return BackgroundWorkUnitRun.NotDue;
        }

        // Stryker disable once Boolean: no synchronization context here, so ConfigureAwait(true) is equivalent
        await check.CheckAsync(cancellationToken).ConfigureAwait(false);

        return BackgroundWorkUnitRun.Ran;
    }
}
