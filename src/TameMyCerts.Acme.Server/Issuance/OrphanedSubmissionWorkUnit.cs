using TameMyCerts.Acme.Domain.BackgroundWork;
using TameMyCerts.Acme.Domain.Orders;
using TameMyCerts.Acme.Persistence.Stores;

namespace TameMyCerts.Acme.Server.Issuance;

/// <summary>
/// Fails the Orders whose submission never completed: a process that died between writing the
/// intent and recording the outcome leaves an Order processing with nobody working on it.
/// </summary>
/// <remarks>
/// The Order fails (ADR 0061) and the intent is written as an Audit Event at Error severity —
/// and to the Diagnostic Log — with everything an operator needs to find the stray request by
/// hand: the Certification Authority, the time window, and the CSR hash. It cannot be found
/// programmatically, because the CA database is never queried (ADR 0019), and it can never be
/// revoked through ACME, because it has no Issuance Record (ADR 0004). Each one is also Admin Event
/// 6016, since an administrator must act on it (ADR 0009). In a farm it runs on one node at a time
/// (<see cref="IFarmExclusiveWorkUnit"/>); the optimistic save of each Order stays, so that one outcome
/// stands should two runs ever meet. <see cref="FinalizationOutcomeRecorder"/> records each one.
/// </remarks>
public sealed class OrphanedSubmissionWorkUnit(
    OrderStore orders,
    TimeProvider clock,
    FinalizationOutcomeRecorder outcomes) : IFarmExclusiveWorkUnit
{
    /// <summary>Orphans are rare; this bounds a cycle after an outage, and the next cycle takes the rest.</summary>
    public const int MaximumOrdersPerCycle = 100;

    /// <inheritdoc/>
    public string Name => "Orphaned submissions";

    /// <inheritdoc/>
    public async Task<BackgroundWorkUnitRun> RunAsync(CancellationToken cancellationToken)
    {
        DateTime now = clock.GetUtcNow().UtcDateTime;
        // Stryker disable once Boolean: no synchronization context here, so ConfigureAwait(true) is equivalent
        IReadOnlyList<Order> lost = await orders
            .SubmittedBeforeAsync(now - Order.SubmissionTimeout, MaximumOrdersPerCycle, cancellationToken)
            .ConfigureAwait(false);

        foreach (Order order in lost)
        {
            cancellationToken.ThrowIfCancellationRequested();

            // Stryker disable once Boolean: no synchronization context here, so ConfigureAwait(true) is equivalent
            await outcomes.RecordAsync(new FinalizationOutcome.Orphaned(order, now), cancellationToken).ConfigureAwait(false);
        }

        return BackgroundWorkUnitRun.Ran;
    }
}
