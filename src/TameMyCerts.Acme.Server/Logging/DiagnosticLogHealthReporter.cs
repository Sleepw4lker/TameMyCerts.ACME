using Serilog.Core;
using Serilog.Events;
using TameMyCerts.Acme.Domain.Auditing;

namespace TameMyCerts.Acme.Server.Logging;

/// <summary>
/// Sits in front of the file sink and reports each write's outcome to <see cref="LoggingHealth"/>,
/// so that a sink that has silently stopped writing shows in readiness rather than nowhere.
/// </summary>
/// <remarks>
/// The logger is built before the container is, so the health object is bound afterwards; until
/// then outcomes are not recorded. A failure is rethrown, which Serilog turns into a self-log
/// line — and those are reported here too, since the file sink's own opening errors never reach
/// <see cref="Emit"/>. Disposing closes the file: Serilog disposes its sinks with the logger.
/// </remarks>
public sealed class DiagnosticLogHealthReporter(ILogEventSink inner) : ILogEventSink, IDisposable
{
    /// <summary>Where outcomes go once the container exists. Null until then.</summary>
    public LoggingHealth? Health { get; set; }

    /// <summary>Passes the event to the file sink and records how the write went, rethrowing a failure.</summary>
    public void Emit(LogEvent logEvent)
    {
        try
        {
            inner.Emit(logEvent);
        }
        catch (Exception exception)
        {
            Health?.DiagnosticLog.RecordFailure(exception.Message);

            throw;
        }

        Health?.DiagnosticLog.RecordSuccess();
    }

    /// <summary>What Serilog's self-log reports: a sink that could not open or write its file.</summary>
    public void ReportSelfLog(string message) => Health?.DiagnosticLog.RecordFailure(message);

    /// <summary>Disposes the file sink, which closes the file.</summary>
    public void Dispose() => (inner as IDisposable)?.Dispose();
}
