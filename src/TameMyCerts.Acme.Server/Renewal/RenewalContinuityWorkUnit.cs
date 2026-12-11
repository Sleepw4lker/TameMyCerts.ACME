using TameMyCerts.Acme.Domain.Administration;
using TameMyCerts.Acme.Domain.Auditing;
using TameMyCerts.Acme.Domain.BackgroundWork;
using TameMyCerts.Acme.Domain.Orders;
using TameMyCerts.Acme.Domain.Renewal;
using TameMyCerts.Acme.Persistence.Stores;

namespace TameMyCerts.Acme.Server.Renewal;

/// <summary>
/// Looks once a day, and at the first background cycle after the ACME Server starts, for
/// certificates it issued that were not renewed, and writes the Admin Events about them
/// (<see cref="RenewalContinuity"/>, ADR 0009).
/// </summary>
/// <remarks>
/// <para>
/// Three reads. The records whose Renewal Window has opened and that nothing has been written
/// about are settled first, where the certificate was revoked or renewed for exactly its Identifier
/// set: the common case, one indexed comparison each, in statements of
/// <see cref="IssuanceRecordStore.RenewalSettlementBatchSize"/> records until one comes back short,
/// so that a backlog never locks the table as a whole. What is left is read
/// with its latest same-set successor, if any. Only the certificates that are then due, or already
/// written about, need the later certificates that share a name with them, read once, in one range
/// of the issue time.
/// </para>
/// <para>
/// Each step a certificate takes is written to its Issuance Record before its Admin Event, and only
/// if the record had not moved meanwhile, so that of two nodes one writes it; an event that is not
/// written, held back by the hourly cap or refused by the channel, moves the record back, and the
/// next evaluation tries again. The records of a step move, and move back, a batch at a time, not
/// one statement each, so that a mass case costs a few statements rather than thousands. One
/// evaluation writes at most <see cref="RenewalContinuity.MaximumSingleEvents"/> single events
/// across all its steps, the Errors first: a step whose certificates no longer fit is written as
/// one summary. An event held back by the cap leaves the evaluation unrecorded, so that the next
/// background cycle tries again rather than the next day; one the channel refused waits for the
/// next day.
/// </para>
/// <para>
/// In a farm it runs on one node at a time (<see cref="IFarmExclusiveWorkUnit"/>), and on the node
/// holding the lock only when that node's own schedule is due: the nodes do not share when they last
/// evaluated, so each still evaluates once a day and after its start, one after the other rather
/// than at once. The later evaluations find the earlier one's steps on the Issuance Records and
/// write nothing twice.
/// </para>
/// </remarks>
public sealed class RenewalContinuityWorkUnit(
    IssuanceRecordStore records,
    RenewalContinuitySchedule schedule,
    AdminEventFloodControl adminEvents,
    CorrelationContext correlation,
    TimeProvider clock) : IFarmExclusiveWorkUnit
{
    // The order in which the steps take the single events: the silent one writes none, then the Errors.
    private static readonly RenewalNotice[] s_stepOrder =
        [RenewalNotice.None, RenewalNotice.Expired, RenewalNotice.Expiring, RenewalNotice.Overdue, RenewalNotice.Resolved];

    /// <inheritdoc/>
    public string Name => "Certificate renewal";

    /// <inheritdoc/>
    public async Task<BackgroundWorkUnitRun> RunAsync(CancellationToken cancellationToken)
    {
        DateTimeOffset started = clock.GetUtcNow();

        if (!schedule.IsDue(started))
        {
            return BackgroundWorkUnitRun.NotDue;
        }

        DateTime now = started.UtcDateTime;

        int settled;

        do
        {
            // Stryker disable once Boolean: no synchronization context here, so ConfigureAwait(true) is equivalent
            settled = await records.SettleRenewedAsync(now, IssuanceRecordStore.RenewalSettlementBatchSize, cancellationToken).ConfigureAwait(false);
        }
        while (settled >= IssuanceRecordStore.RenewalSettlementBatchSize);

        // Stryker disable once Boolean: no synchronization context here, so ConfigureAwait(true) is equivalent
        IReadOnlyList<RenewalCandidate> candidates = await records.RenewalCandidatesAsync(now, cancellationToken).ConfigureAwait(false);

        // Stryker disable once Boolean: no synchronization context here, so ConfigureAwait(true) is equivalent
        IReadOnlyList<IssuedIdentifiers> later = await LaterSharingAsync(
            [.. candidates.Where(candidate => RenewalContinuity.NeedsCoverage(candidate, now))],
            cancellationToken).ConfigureAwait(false);

        List<RenewalTransition> transitions = [];

        foreach (RenewalCandidate candidate in candidates)
        {
            if (RenewalContinuity.Decide(candidate, later, now) is RenewalTransition transition)
            {
                transitions.Add(transition);
            }
        }

        int singleEventsLeft = RenewalContinuity.MaximumSingleEvents;
        bool heldBack = false;

        foreach (IGrouping<RenewalNotice, RenewalTransition> step in transitions
            .GroupBy(transition => transition.IsSilent ? RenewalNotice.None : transition.To)
            .OrderBy(step => Array.IndexOf(s_stepOrder, step.Key)))
        {
            // Stryker disable once Boolean: no synchronization context here, so ConfigureAwait(true) is equivalent
            StepTaken taken = await TakeAsync(step.Key, [.. step], singleEventsLeft, cancellationToken).ConfigureAwait(false);
            singleEventsLeft -= taken.SingleEvents;
            heldBack |= taken.HeldBack;
        }

        if (!heldBack)
        {
            schedule.Evaluated(started);
        }

        return BackgroundWorkUnitRun.Ran;
    }

    /// <summary>
    /// The certificates issued after the earliest of <paramref name="due"/> and not revoked that share
    /// a name with any of them: the rest of what was issued since is read and passed over.
    /// </summary>
    private async Task<IReadOnlyList<IssuedIdentifiers>> LaterSharingAsync(IReadOnlyList<RenewalCandidate> due, CancellationToken cancellationToken)
    {
        if (due.Count is 0)
        {
            return [];
        }

        HashSet<string> wanted = new(due.SelectMany(candidate => RenewalContinuity.NamesOf(candidate.Identifiers)), Identifier.JoinedNameComparer);
        List<IssuedIdentifiers> sharing = [];

        // Stryker disable once Boolean: no synchronization context here, so ConfigureAwait(true) is equivalent
        await foreach (IssuedIdentifiers issued in records
            .UnrevokedIssuedAfterAsync(due.Min(candidate => candidate.IssuedAtUtc))
            .WithCancellation(cancellationToken)
            .ConfigureAwait(false))
        {
            if (RenewalContinuity.NamesOf(issued.Identifiers).Any(wanted.Contains))
            {
                sharing.Add(issued);
            }
        }

        return sharing;
    }

    /// <summary>
    /// Takes one step for every certificate in it: silently for <see cref="RenewalNotice.None"/>,
    /// which stands for the certificates settled before anything was written about them; one event
    /// each while they all fit in <paramref name="singleEventsLeft"/>; one summary otherwise. The
    /// records move first, in batches, and only those this evaluation moved are written about; those
    /// whose event was not written move back, in batches too.
    /// </summary>
    private async Task<StepTaken> TakeAsync(RenewalNotice step, IReadOnlyList<RenewalTransition> transitions, int singleEventsLeft, CancellationToken cancellationToken)
    {
        // Stryker disable once Boolean: no synchronization context here, so ConfigureAwait(true) is equivalent
        IReadOnlyList<RenewalTransition> moved = await MoveAsync(transitions, cancellationToken).ConfigureAwait(false);

        if (step is RenewalNotice.None)
        {
            return default;
        }

        if (transitions.Count <= singleEventsLeft)
        {
            StepTaken taken = default;
            List<RenewalTransition> unwritten = [];

            foreach (RenewalTransition transition in moved)
            {
                AdminEventWriteOutcome outcome = adminEvents.Occur(RenewalContinuity.EventFor(transition, correlation.Current));
                taken = new StepTaken(taken.SingleEvents + 1, taken.HeldBack || outcome is AdminEventWriteOutcome.Suppressed);

                if (outcome is not AdminEventWriteOutcome.Written)
                {
                    unwritten.Add(transition);
                }
            }

            // Stryker disable once Boolean: no synchronization context here, so ConfigureAwait(true) is equivalent
            await MoveBackAsync(unwritten, cancellationToken).ConfigureAwait(false);

            return taken;
        }

        AdminEventWriteOutcome summarised = moved.Count is 0
            ? AdminEventWriteOutcome.NotDue
            : adminEvents.Occur(RenewalContinuity.SummaryFor(step, moved, correlation.Current));

        if (summarised is AdminEventWriteOutcome.NotDue or AdminEventWriteOutcome.Written)
        {
            return default;
        }

        // Stryker disable once Boolean: no synchronization context here, so ConfigureAwait(true) is equivalent
        await MoveBackAsync(moved, cancellationToken).ConfigureAwait(false);

        return new StepTaken(0, summarised is AdminEventWriteOutcome.Suppressed);
    }

    /// <summary>Moves the records of the transitions, a batch of a kind at a time, and returns the transitions this evaluation moved, in their order.</summary>
    private async Task<IReadOnlyList<RenewalTransition>> MoveAsync(IReadOnlyList<RenewalTransition> transitions, CancellationToken cancellationToken)
    {
        HashSet<string> moved = new(StringComparer.Ordinal);

        foreach (IGrouping<(RenewalNotice From, RenewalNotice To), RenewalTransition> kind in transitions.GroupBy(transition => (transition.Candidate.Notice, transition.To)))
        {
            // Stryker disable once Boolean: no synchronization context here, so ConfigureAwait(true) is equivalent
            moved.UnionWith(await records.TryMoveRenewalNoticesAsync(
                [.. kind.Select(transition => transition.Candidate)],
                kind.Key.From,
                kind.Key.To,
                correlation.Current,
                cancellationToken).ConfigureAwait(false));
        }

        return [.. transitions.Where(transition => moved.Contains(transition.Candidate.Id))];
    }

    /// <summary>Moves the records of the transitions back to where they were, a batch of a kind at a time.</summary>
    private async Task MoveBackAsync(IReadOnlyList<RenewalTransition> transitions, CancellationToken cancellationToken)
    {
        foreach (IGrouping<(RenewalNotice From, RenewalNotice To), RenewalTransition> kind in transitions.GroupBy(transition => (transition.Candidate.Notice, transition.To)))
        {
            // Stryker disable once Boolean: no synchronization context here, so ConfigureAwait(true) is equivalent
            await records.MoveRenewalNoticesBackAsync(
                [.. kind.Select(transition => transition.Candidate)],
                kind.Key.To,
                kind.Key.From,
                cancellationToken).ConfigureAwait(false);
        }
    }

    /// <summary>What one step took: how many single events it attempted, and whether the cap held any of its events back.</summary>
    private readonly record struct StepTaken(int SingleEvents, bool HeldBack);
}
