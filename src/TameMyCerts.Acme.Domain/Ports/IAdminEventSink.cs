using TameMyCerts.Acme.Domain.Administration;

namespace TameMyCerts.Acme.Domain.Ports;

/// <summary>
/// Where Admin Events are written: the <c>TameMyCerts-ACME/Admin</c> channel of the Windows Event
/// Log in a deployment, a fake in tests.
/// </summary>
/// <remarks>
/// Nothing writes to it directly: every Admin Event goes through
/// <see cref="AdminEventFloodControl"/>, which decides whether it is due, holds the hourly cap and
/// keeps a failed write from reaching the operation (ADR 0009).
/// </remarks>
public interface IAdminEventSink
{
    /// <summary>Writes one Admin Event. An implementation may throw; the flood control catches it.</summary>
    void Write(AdminEvent adminEvent);
}
