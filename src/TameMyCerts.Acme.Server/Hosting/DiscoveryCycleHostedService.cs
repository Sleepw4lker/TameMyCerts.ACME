using System.Diagnostics.CodeAnalysis;
using TameMyCerts.Acme.Domain.BackgroundWork;

namespace TameMyCerts.Acme.Server.Hosting;

/// <summary>
/// Invokes <see cref="IDiscoveryCycle"/> on a schedule of its own, beside the background cycle.
/// </summary>
/// <remarks>
/// Everything this service knows is when to run; everything a run does lives in
/// <see cref="DiscoveryCycle"/>, which is exercised directly (ADR 0005).
/// </remarks>
[ExcludeFromCodeCoverage(Justification =
    "Schedules the discovery cycle and decides nothing; the cycle itself is covered (ADR 0010).")]
public sealed partial class DiscoveryCycleHostedService(
    IDiscoveryCycle cycle,
    DiscoveryCycleScheduler scheduler,
    ILogger<DiscoveryCycleHostedService> logger) : BackgroundService
{
    /// <inheritdoc/>
    protected override Task ExecuteAsync(CancellationToken stoppingToken) =>
        scheduler.RunAsync(RunCycleAsync, stoppingToken);

    private async Task RunCycleAsync(CancellationToken stoppingToken)
    {
        BackgroundCycleReport report = await cycle.RunOnceAsync(stoppingToken).ConfigureAwait(false);

        Log.CycleRan(logger, report.Outcomes.Count);
    }

    private static partial class Log
    {
        [LoggerMessage(Level = LogLevel.Debug, Message = "Discovery cycle ran {WorkUnitCount} work units.")]
        public static partial void CycleRan(ILogger logger, int workUnitCount);
    }
}
