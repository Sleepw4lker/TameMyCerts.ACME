using TameMyCerts.Acme.Server.Auditing;

namespace TameMyCerts.Acme.Server.Tests.Auditing;

/// <summary>
/// The one provider instance of the test process. The runtime refuses a second
/// <c>EventSource</c> with the same identifier while one is alive, so every test that writes
/// through the real sink shares this one and tells its own events apart by correlation identifier.
/// </summary>
internal static class SharedAuditEventSource
{
    public static AuditEventSource Instance { get; } = new();
}
