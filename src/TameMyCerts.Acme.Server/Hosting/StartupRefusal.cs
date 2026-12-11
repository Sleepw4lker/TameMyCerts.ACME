using System.Diagnostics.CodeAnalysis;
using Microsoft.Extensions.Logging.Abstractions;
using TameMyCerts.Acme.Domain.Administration;
using TameMyCerts.Acme.Domain.Auditing;
using TameMyCerts.Acme.Server.Auditing;

namespace TameMyCerts.Acme.Server.Hosting;

/// <summary>
/// Writes Admin Event 6303 where the ACME Server refuses to start, from the place that knows why,
/// so that the refusal is in the Admin channel in its own words rather than only as the ASP.NET Core
/// Module's generic 500.30 entry (ADR 0009).
/// </summary>
/// <remarks>
/// A one-off event: the process ends with it, and the flood control's memory with the process, so
/// nothing could write its end. The next start that succeeds is Audit Event 5000.
/// </remarks>
public sealed class StartupRefusal(AdminEventFloodControl floodControl, TimeProvider clock)
{
    /// <summary>Writes the refusal. Never throws: the refusal itself must reach the host.</summary>
    public void Report(StartupRefusalCause cause, string reason) =>
        floodControl.Occur(AdminEvents.ServiceStartRefused.Create(
            AdminEventEnvelope.ForOccurrence(nameof(AdminEvents.ServiceStartRefused), clock.GetUtcNow(), CorrelationContext.None),
            cause.ToString(),
            reason));

    /// <summary>
    /// Writes the refusal before any service exists, as the Diagnostic Log's own settings are
    /// judged: straight through the provider, which needs nothing but itself.
    /// </summary>
    [ExcludeFromCodeCoverage(Justification =
        "Builds the real Event Tracing for Windows adapters before the container exists; the refusal it writes is the same as Report's (ADR 0010).")]
    public static void ReportWithoutServices(StartupRefusalCause cause, string reason)
    {
        try
        {
            using EtwAuditEventTransport transport = new();
            new StartupRefusal(
                new AdminEventFloodControl(new EventLogAdminEventSink(transport), TimeProvider.System, NullLogger<AdminEventFloodControl>.Instance),
                TimeProvider.System).Report(cause, reason);
        }
        catch (Exception exception) when (exception is not OutOfMemoryException)
        {
            // The provider could not be registered; the refusal still reaches the host.
        }
    }
}
