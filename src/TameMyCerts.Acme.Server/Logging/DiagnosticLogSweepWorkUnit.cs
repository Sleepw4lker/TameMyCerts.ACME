using Microsoft.Extensions.Options;
using TameMyCerts.Acme.Domain.BackgroundWork;

namespace TameMyCerts.Acme.Server.Logging;

/// <summary>
/// Sweeps the Diagnostic Log directory for files past their retention, which the sweep at start
/// alone cannot do on a worker that runs for weeks. The background cycle runs more often than
/// the files need looking at, so the unit does its work at most once an hour, and reports the
/// cycles in between as <see cref="BackgroundWorkUnitRun.NotDue"/>.
/// </summary>
public sealed class DiagnosticLogSweepWorkUnit(
    IOptions<DiagnosticLogOptions> options,
    TimeProvider clock) : IBackgroundWorkUnit
{
    /// <summary>How long the unit waits between sweeps.</summary>
    public static readonly TimeSpan Interval = TimeSpan.FromHours(1);

    private DateTimeOffset? _lastSweptAt;

    /// <inheritdoc/>
    public string Name => "Diagnostic Log retention";

    /// <inheritdoc/>
    public Task<BackgroundWorkUnitRun> RunAsync(CancellationToken cancellationToken)
    {
        DateTimeOffset now = clock.GetUtcNow();

        if (!WorkSchedule.IsDue(_lastSweptAt, now, Interval))
        {
            return Task.FromResult(BackgroundWorkUnitRun.NotDue);
        }

        _lastSweptAt = now;
        DiagnosticLogOptions current = options.Value;
        DiagnosticLogDirectorySweep.Run(current.Directory, current.RetainedFileCountLimit, current.RetainedDays, now, Environment.ProcessId);

        return Task.FromResult(BackgroundWorkUnitRun.Ran);
    }
}
