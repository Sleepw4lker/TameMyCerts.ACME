using TameMyCerts.Acme.Server.Health;

namespace TameMyCerts.Acme.Server.Hosting;

/// <summary>
/// Measures the Validation queue once as the ACME Server starts, before the Validation engine has
/// taken anything from it, so that Challenges left overdue while the process was down are reported
/// (<see cref="ValidationEngineCheck"/>). Registered before the engine's hosted service for that
/// reason; a queue that cannot be read is part of the verdict and never stops the start.
/// </summary>
public sealed class ValidationEngineStartupCheck(ValidationEngineCheck check) : IHostedService
{
    /// <inheritdoc/>
    public Task StartAsync(CancellationToken cancellationToken) => check.MeasureAsync(cancellationToken);

    /// <inheritdoc/>
    public Task StopAsync(CancellationToken cancellationToken) => Task.CompletedTask;
}
