namespace TameMyCerts.Acme.Domain.BackgroundWork;

/// <summary>
/// One piece of work the ACME Server performs away from a request — the retention sweep, the
/// database capacity measurement. Registered at compile time and run by <see cref="IBackgroundCycle"/>.
/// </summary>
public interface IBackgroundWorkUnit
{
    /// <summary>Names the unit in the cycle's report, in the Diagnostic Log and in the readiness report.</summary>
    string Name { get; }

    /// <summary>
    /// Does one pass of the unit's work, or nothing when the unit keeps a schedule of its own and
    /// is not due. A throw is recorded as the unit's failure in this cycle, and the next cycle tries again.
    /// </summary>
    /// <returns>
    /// <see cref="BackgroundWorkUnitRun.Ran"/> when the unit did its work, <see cref="BackgroundWorkUnitRun.NotDue"/>
    /// when it was not due: a cycle it sat out neither counts towards nor clears a run of failures.
    /// </returns>
    Task<BackgroundWorkUnitRun> RunAsync(CancellationToken cancellationToken);
}
