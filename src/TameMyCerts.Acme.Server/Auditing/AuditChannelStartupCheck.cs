using TameMyCerts.Acme.Domain.Auditing;

namespace TameMyCerts.Acme.Server.Auditing;

/// <summary>
/// Confirms at startup that the audit channel is registered, so that a missing installer step is
/// a loud deployment error in the Diagnostic Log and degraded health, not a per-request surprise.
/// </summary>
/// <remarks>
/// It does not stop the ACME Server from starting (ADR 0028): an ACME Server that issues with a
/// degraded audit sink is the lesser evil next to one that refuses every client because a channel
/// registration was lost, and the readiness endpoint carries the degradation to whoever watches.
/// Every Audit Event written before the registration is repaired is escalated the same way, so
/// the condition stays visible until it is fixed.
/// </remarks>
public sealed partial class AuditChannelStartupCheck(
    IAuditChannelRegistration registration,
    LoggingHealth health,
    ILogger<AuditChannelStartupCheck> logger) : IHostedService
{
    /// <inheritdoc/>
    public Task StartAsync(CancellationToken cancellationToken)
    {
        AuditChannelRegistrationStatus status;

        try
        {
            status = registration.Inspect();
        }
        catch (Exception exception)
        {
            Degrade($"the Event Log service could not be asked: {exception.Message}");
            Log.RegistrationNotInspected(logger, exception);

            return Task.CompletedTask;
        }

        if (status.IsUsable)
        {
            Log.ChannelUsable(logger, AuditChannel.ChannelName);
        }
        else
        {
            Degrade(status.Describe());
        }

        return Task.CompletedTask;
    }

    /// <inheritdoc/>
    public Task StopAsync(CancellationToken cancellationToken) => Task.CompletedTask;

    private void Degrade(string problem)
    {
        Log.ChannelNotUsable(logger, problem);
        health.AuditSink.RecordFailure($"The audit channel is not usable: {problem}.");
    }

    private static partial class Log
    {
        [LoggerMessage(Level = LogLevel.Error, Message = "The audit channel's registration could not be inspected.")]
        public static partial void RegistrationNotInspected(ILogger logger, Exception exception);

        [LoggerMessage(Level = LogLevel.Information, Message = "The audit channel {Channel} is registered and enabled.")]
        public static partial void ChannelUsable(ILogger logger, string channel);

        [LoggerMessage(
            Level = LogLevel.Error,
            Message = "The audit channel is not usable: {Problem}. Audit Events are being lost. Register the manifest with the " +
                "wevtutil commands in the User Guide chapter \"The audit channel\", or repair the installation.")]
        public static partial void ChannelNotUsable(ILogger logger, string problem);
    }
}
