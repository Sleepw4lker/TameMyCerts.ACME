using Microsoft.Extensions.Options;
using TameMyCerts.Acme.Domain.Administration;
using TameMyCerts.Acme.Domain.Auditing;
using TameMyCerts.Acme.Domain.BackgroundWork;
using TameMyCerts.Acme.Domain.Directory;

namespace TameMyCerts.Acme.Server.Health;

/// <summary>
/// Watches the discovery cycle from the background cycle, and writes Admin Event 6120 when no
/// probe round has completed for longer than
/// <see cref="CertificationAuthorityReachabilityWorkUnit.RoundStalenessThreshold"/>, 6121 when one
/// completes again (ADR 0009, ADR 0028).
/// </summary>
/// <remarks>
/// It runs every background cycle and cannot run in the discovery cycle: a stalled cycle runs
/// nothing, its own watchdog included. Before the first round it measures from its own first run,
/// so that a discovery cycle that never completes a round after a start is reported too. A clock
/// set back behind the time it measures from restarts the wait where the set-back is noticed.
/// </remarks>
public sealed class DiscoveryCycleWatchdogWorkUnit(
    CertificationAuthorityReachabilityMonitor rounds,
    AdminConditionTrackers conditions,
    IOptionsMonitor<HealthOptions> options,
    CorrelationContext correlation,
    TimeProvider clock) : IBackgroundWorkUnit
{
    /// <summary>The condition's key.</summary>
    public const string Condition = nameof(AdminEvents.DiscoveryCycleStalled);

    private readonly AdminConditionTracker _conditions = conditions.Track(
        AdminConditionPolicy.ClearOnAbsenceSince(AdminConditionCount.SinceReportedOnceWritten),
        StringComparer.Ordinal,
        AdminEvents.DiscoveryCycleStalled);

    // The last round the monitor reported, and the time the wait is measured from: that round's,
    // the watchdog's first run before any, or the moment a clock set back behind either was noticed.
    private DateTimeOffset? _roundSeen;
    private DateTimeOffset? _lastRound;

    /// <inheritdoc/>
    public string Name => "Discovery cycle watchdog";

    /// <inheritdoc/>
    public Task<BackgroundWorkUnitRun> RunAsync(CancellationToken cancellationToken)
    {
        DateTimeOffset now = clock.GetUtcNow();

        if (rounds.LastProbedAt is DateTimeOffset probedAt && probedAt != _roundSeen)
        {
            _roundSeen = probedAt;
            _lastRound = probedAt;
        }

        // A last round later than now means the clock was set back, by a snapshot restore or by
        // hand: the wait restarts where the set-back was noticed, so that a stall right after it
        // is raised a full threshold later rather than once the clock has caught up.
        // Stryker disable once Equality: a last round equal to now is set to now, which it already is
        if (_lastRound is not DateTimeOffset lastRound || lastRound > now)
        {
            lastRound = now;
            _lastRound = now;
        }

        TimeSpan threshold = CertificationAuthorityReachabilityWorkUnit.RoundStalenessThreshold(options.CurrentValue.CertificationAuthorityProbeInterval);

        string correlationId = correlation.Current;
        AdminConditionEvent resumed = new(AdminEvents.DiscoveryCycleResumed, correlationId, [], []);

        if (now - lastRound > threshold)
        {
            _conditions.Present(
                new AdminConditionFact(Condition) { Since = lastRound },
                _ => new AdminConditionEvent(AdminEvents.DiscoveryCycleStalled, correlationId, [], [AdminFieldValues.Seconds(threshold)]),
                _ => resumed);
        }
        else
        {
            _conditions.Absent(Condition, _ => resumed);
        }

        return Task.FromResult(BackgroundWorkUnitRun.Ran);
    }
}
