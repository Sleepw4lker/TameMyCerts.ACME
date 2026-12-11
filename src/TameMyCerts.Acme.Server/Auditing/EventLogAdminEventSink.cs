using System.ComponentModel;
using System.Diagnostics.Tracing;
using TameMyCerts.Acme.Domain.Administration;
using TameMyCerts.Acme.Domain.Ports;

namespace TameMyCerts.Acme.Server.Auditing;

/// <summary>
/// The Admin Event sink a deployment runs on: writes each Admin Event to the
/// <c>TameMyCerts-ACME/Admin</c> channel of the same provider as the audit channel, with the
/// descriptor the schema declares for its identifier, directly to Event Tracing for Windows
/// (ADR 0009, ADR 0027), through <see cref="ProviderEventWriter"/>.
/// </summary>
/// <remarks>
/// Its fields are held to the same rules as an Audit Event's (<see cref="AuditEventValidation"/>).
/// A refused write throws; <see cref="AdminEventFloodControl"/>, the only caller, logs and counts it
/// rather than failing the operation that raised the event.
/// </remarks>
public sealed class EventLogAdminEventSink(IAuditEventTransport transport) : IAdminEventSink
{
    /// <inheritdoc/>
    /// <exception cref="ArgumentException">
    /// The event is not one the provider declares for the Admin channel, or its fields are not the ones declared.
    /// </exception>
    /// <exception cref="InvalidOperationException">Nothing is listening to the Admin channel.</exception>
    /// <exception cref="Win32Exception">Event Tracing for Windows refused the write.</exception>
    public void Write(AdminEvent adminEvent) =>
        ProviderEventWriter.Write(
            transport,
            EventChannel.Admin,
            "Admin Event",
            adminEvent.Id,
            adminEvent.Name,
            AuditEventValidation.NormalizeFields(adminEvent.Fields));
}
