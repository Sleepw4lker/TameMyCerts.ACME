namespace TameMyCerts.Acme.Server.Auditing;

/// <summary>
/// The Event Tracing for Windows provider the Audit Events are written through, as far as the sink
/// needs to know it. The one implementation is <see cref="EtwAuditEventTransport"/>, a thin adapter
/// over <c>advapi32</c>; a fake stands in for it in tests (ADR 0010, ADR 0027).
/// </summary>
public interface IAuditEventTransport
{
    /// <summary>
    /// Whether any session listens to the event: the channel is registered and enabled. An ETW write
    /// with no listener is a silent success, which is what an unregistered channel looks like.
    /// </summary>
    bool IsEnabled(AuditEventDescriptor descriptor);

    /// <summary>Writes the event and returns the Win32 status: zero for success.</summary>
    /// <param name="descriptor">What names the event to the Event Log service.</param>
    /// <param name="payload">The field values, laid out by <see cref="AuditPayloadEncoding"/>.</param>
    uint Write(AuditEventDescriptor descriptor, byte[] payload);
}
