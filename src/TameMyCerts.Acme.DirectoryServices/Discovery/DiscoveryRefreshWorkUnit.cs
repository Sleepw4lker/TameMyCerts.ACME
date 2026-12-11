using Microsoft.Extensions.Options;
using TameMyCerts.Acme.DirectoryServices.Configuration;
using TameMyCerts.Acme.Domain.BackgroundWork;

namespace TameMyCerts.Acme.DirectoryServices.Discovery;

/// <summary>
/// Refreshes discovery from the discovery cycle, once the refresh interval has passed since the
/// last attempt, or earlier when a refresh was asked for.
/// </summary>
/// <remarks>
/// <para>
/// The cycle ticks more often than Active Directory should be read, so the unit keeps its own
/// schedule. It counts from the last attempt rather than the last success, so that a domain
/// controller outage is retried at the same pace rather than on every cycle.
/// </para>
/// <para>
/// A <see cref="DiscoveryRefreshRequest"/> makes the refresh due at the next cycle: finalization
/// asks for one when the Request Agent Certificate discovery resolved could not sign. The request
/// is taken on every run, so a refresh that was due anyway answers it too.
/// </para>
/// <para>
/// A cycle it is not due in reports <see cref="BackgroundWorkUnitRun.NotDue"/>, so that a refresh
/// that keeps failing is counted by its attempts, not by the cycles between them.
/// </para>
/// </remarks>
public sealed class DiscoveryRefreshWorkUnit(
    DiscoveredCertificationAuthorityCatalog catalog,
    IOptionsMonitor<DiscoveryOptions> options,
    DiscoveryRefreshRequest refreshRequest,
    TimeProvider clock) : IDiscoveryWorkUnit
{
    /// <inheritdoc/>
    public string Name => "Active Directory discovery";

    /// <inheritdoc/>
    public async Task<BackgroundWorkUnitRun> RunAsync(CancellationToken cancellationToken)
    {
        bool requested = refreshRequest.TryTake();

        if (!requested && !WorkSchedule.IsDue(catalog.LastAttemptedAt, clock.GetUtcNow(), options.CurrentValue.RefreshInterval))
        {
            return BackgroundWorkUnitRun.NotDue;
        }

        // Stryker disable once Boolean: no synchronization context here, so ConfigureAwait(true) is equivalent
        await catalog.RefreshAsync(cancellationToken).ConfigureAwait(false);

        return BackgroundWorkUnitRun.Ran;
    }
}
