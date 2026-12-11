using System.ComponentModel;
using System.Diagnostics.CodeAnalysis;
using System.Runtime.InteropServices;

namespace TameMyCerts.Acme.Server.Auditing;

/// <summary>
/// Registers the audit channel's provider with Event Tracing for Windows and writes events to it
/// directly, with <c>EventRegister</c> and <c>EventWriteTransfer</c> from <c>advapi32</c>. An adapter
/// with no logic of its own, excluded from coverage (ADR 0010).
/// </summary>
/// <remarks>
/// <see cref="System.Diagnostics.Tracing.EventSource"/> would do the same, and sets the bits of
/// four session keywords on every event it writes, with no way to stop it; written directly, an
/// event carries the channel's bit and its family's and nothing else (ADR 0027). The provider is
/// registered under <see cref="AuditChannel.ProviderGuid"/>, the identifier the manifest binds by.
/// </remarks>
[ExcludeFromCodeCoverage(Justification = "Adapter: calls advapi32 and holds no logic; a fake stands in for it in tests, and the registered channel proves it (ADR 0010, ADR 0027).")]
public sealed partial class EtwAuditEventTransport : IAuditEventTransport, IDisposable
{
    private readonly ulong _registration;

    /// <summary>Registers the provider.</summary>
    /// <exception cref="Win32Exception">The registration was refused.</exception>
    public EtwAuditEventTransport()
    {
        var provider = Guid.Parse(AuditChannel.ProviderGuid);
        uint status = EventRegister(in provider, 0, 0, out _registration);

        if (status != 0)
        {
            throw new Win32Exception((int)status, $"Registering the provider {AuditChannel.ProviderName} with Event Tracing for Windows failed.");
        }
    }

    /// <inheritdoc/>
    public bool IsEnabled(AuditEventDescriptor descriptor) => EventEnabled(_registration, in descriptor) != 0;

    /// <inheritdoc/>
    public uint Write(AuditEventDescriptor descriptor, byte[] payload)
    {
        var pinned = GCHandle.Alloc(payload, GCHandleType.Pinned);

        try
        {
            EventDataDescriptor data = new((ulong)pinned.AddrOfPinnedObject(), (uint)payload.Length, 0);

            return EventWriteTransfer(_registration, in descriptor, 0, 0, 1, in data);
        }
        finally
        {
            pinned.Free();
        }
    }

    /// <inheritdoc/>
    public void Dispose() => _ = EventUnregister(_registration);

    // EVENT_DATA_DESCRIPTOR: a pointer, a size and a reserved word.
    [StructLayout(LayoutKind.Sequential)]
    private readonly record struct EventDataDescriptor(ulong Pointer, uint Size, uint Reserved);

    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [LibraryImport("advapi32.dll")]
    private static partial uint EventRegister(in Guid providerId, nint enableCallback, nint callbackContext, out ulong registrationHandle);

    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [LibraryImport("advapi32.dll")]
    private static partial uint EventUnregister(ulong registrationHandle);

    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [LibraryImport("advapi32.dll")]
    private static partial byte EventEnabled(ulong registrationHandle, in AuditEventDescriptor descriptor);

    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [LibraryImport("advapi32.dll")]
    private static partial uint EventWriteTransfer(
        ulong registrationHandle, in AuditEventDescriptor descriptor, nint activityId, nint relatedActivityId, uint userDataCount, in EventDataDescriptor userData);
}
