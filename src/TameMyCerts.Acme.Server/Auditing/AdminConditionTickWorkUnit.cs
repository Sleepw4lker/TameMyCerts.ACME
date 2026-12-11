using TameMyCerts.Acme.Domain.Administration;
using TameMyCerts.Acme.Domain.BackgroundWork;

namespace TameMyCerts.Acme.Server.Auditing;

/// <summary>
/// Has every Admin Event condition tracker apply its policy, every background cycle: clears the
/// conditions time has ended, forgets the counts time has passed and measures the windows again
/// (ADR 0009).
/// </summary>
/// <remarks>
/// It runs immediately before the flood control's flush (<see cref="AdminEventSuppressionWorkUnit"/>),
/// so that a condition time has ended is cleared before the flush would repeat it. The trackers write
/// through the flood control, which never throws, so neither does this unit.
/// </remarks>
public sealed class AdminConditionTickWorkUnit(AdminConditionTrackers conditions) : IBackgroundWorkUnit
{
    /// <inheritdoc/>
    public string Name => "Admin Event conditions";

    /// <inheritdoc/>
    public Task<BackgroundWorkUnitRun> RunAsync(CancellationToken cancellationToken) =>
        Task.FromResult(conditions.Tick() ? BackgroundWorkUnitRun.Ran : BackgroundWorkUnitRun.NotDue);
}
