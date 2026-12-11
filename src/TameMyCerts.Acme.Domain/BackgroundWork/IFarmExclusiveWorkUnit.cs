namespace TameMyCerts.Acme.Domain.BackgroundWork;

/// <summary>
/// A background work unit that runs on one node of a farm at a time: the database maintenance, whose
/// sweeps and table-wide reads would otherwise run once per node against the same rows, block on
/// each other's locks, and deadlock when their scan and delete orders interleave.
/// </summary>
/// <remarks>
/// <see cref="BackgroundCycle"/> asks <see cref="IWorkUnitLock"/> for the lock named
/// <see cref="LockResourcePrefix"/> plus the unit's <see cref="IBackgroundWorkUnit.Name"/> before
/// it runs the unit, and lets go of it afterwards. A node that is not granted it at once records
/// the unit as not due for that cycle: another node is doing the work. The cheap measurements every
/// node needs for itself (capacity, health, the queue) are not farm exclusive.
/// </remarks>
public interface IFarmExclusiveWorkUnit : IBackgroundWorkUnit
{
    /// <summary>What every farm-exclusive unit's lock name starts with, so that it names this product.</summary>
    const string LockResourcePrefix = "TameMyCerts.Acme.";
}
