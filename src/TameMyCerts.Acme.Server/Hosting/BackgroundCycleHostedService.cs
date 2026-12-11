using System.Diagnostics.CodeAnalysis;
using Microsoft.Extensions.Options;
using TameMyCerts.Acme.Domain.BackgroundWork;
using TameMyCerts.Acme.Server.Composition;

namespace TameMyCerts.Acme.Server.Hosting;

/// <summary>
/// Invokes <see cref="IBackgroundCycle"/> on a schedule.
/// </summary>
/// <remarks>
/// Everything this service knows is when to run; everything a run does lives in
/// <see cref="BackgroundCycle"/>, which is exercised directly. Keeping the schedule out of the work
/// is what lets a test drive a cycle to completion instead of waiting for one — and it is why
/// there is nothing here to decide, and so nothing here to cover.
/// </remarks>
[ExcludeFromCodeCoverage(Justification =
    "Schedules the background cycle and decides nothing; the cycle itself is covered (ADR 0010).")]
public sealed partial class BackgroundCycleHostedService(
    IBackgroundCycle cycle,
    IOptions<BackgroundCycleOptions> options,
    BackgroundCycleScheduler scheduler,
    ILogger<BackgroundCycleHostedService> logger) : BackgroundService
{
    /// <inheritdoc/>
    protected override Task ExecuteAsync(CancellationToken stoppingToken) =>
        scheduler.RunAsync(options.Value.Interval, RunCycleAsync, stoppingToken);

    private async Task RunCycleAsync(CancellationToken stoppingToken)
    {
        BackgroundCycleReport report = await cycle.RunOnceAsync(stoppingToken).ConfigureAwait(false);

        Log.CycleRan(logger, report.Outcomes.Count);
    }

    private static partial class Log
    {
        [LoggerMessage(Level = LogLevel.Debug, Message = "Background cycle ran {WorkUnitCount} work units.")]
        public static partial void CycleRan(ILogger logger, int workUnitCount);
    }
}
