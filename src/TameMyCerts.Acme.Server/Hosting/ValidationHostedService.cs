using System.Diagnostics.CodeAnalysis;
using Microsoft.Extensions.Options;
using TameMyCerts.Acme.Server.Composition;
using TameMyCerts.Acme.Validation;

namespace TameMyCerts.Acme.Server.Hosting;

/// <summary>
/// Runs the Validation engine's loop for the life of the process, beside the background cycle and
/// the discovery cycle (ADR 0005).
/// </summary>
/// <remarks>
/// Everything a run does lives in <see cref="ValidationPool"/>, which is exercised directly, loop
/// included. The engine looks at its queue at once when a client answers a Challenge, when the
/// earliest retry it knows of falls due, and as often as the background cycle runs, which finds the
/// retries other nodes of a farm scheduled.
/// </remarks>
[ExcludeFromCodeCoverage(Justification =
    "Starts the Validation engine's loop and decides nothing; the loop itself is covered (ADR 0010).")]
public sealed class ValidationHostedService(
    ValidationPool pool,
    IOptions<BackgroundCycleOptions> options) : BackgroundService
{
    /// <inheritdoc/>
    protected override Task ExecuteAsync(CancellationToken stoppingToken) =>
        pool.RunAsync(options.Value.Interval, stoppingToken);
}
