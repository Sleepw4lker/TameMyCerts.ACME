using TameMyCerts.Acme.Domain.Administration;
using TameMyCerts.Acme.Domain.BackgroundWork;

namespace TameMyCerts.Acme.Server.Auditing;

/// <summary>
/// Ends the Admin Event cap's window once it is over, every background cycle, so that the summary
/// of what it held back (<see cref="AdminEvents.AdminEventsSuppressed"/>) is written when the hour
/// ends rather than whenever the next Admin Event comes; and writes the clears the channel refused
/// and the daily repeat of every condition nobody raised again (ADR 0009).
/// </summary>
/// <remarks>
/// It is the cycle's last unit, so that every measurement before it has raised what it found. The
/// flood control never throws, so neither does this unit: a write the sink refused is in the
/// Diagnostic Log and in <see cref="AdminEventFloodControl.FailedWrites"/>.
/// </remarks>
public sealed class AdminEventSuppressionWorkUnit(AdminEventFloodControl floodControl) : IBackgroundWorkUnit
{
    /// <inheritdoc/>
    public string Name => "Admin Event suppression summary";

    /// <inheritdoc/>
    public Task<BackgroundWorkUnitRun> RunAsync(CancellationToken cancellationToken) =>
        Task.FromResult(floodControl.FlushSuppressed() ? BackgroundWorkUnitRun.Ran : BackgroundWorkUnitRun.NotDue);
}
