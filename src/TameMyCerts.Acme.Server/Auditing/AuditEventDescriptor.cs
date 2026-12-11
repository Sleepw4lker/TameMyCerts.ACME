using System.Runtime.InteropServices;

namespace TameMyCerts.Acme.Server.Auditing;

/// <summary>
/// What ETW calls an <c>EVENT_DESCRIPTOR</c>: the sixteen bytes that name an event to the Event Log
/// service, which looks the event up in the registered manifest by identifier and version, routes
/// it to the channel by <see cref="Channel"/> and its keyword bit, and renders it with the task,
/// level and template the manifest declares for them (ADR 0027).
/// </summary>
/// <remarks>
/// The layout is the native one, field for field, because the adapter hands the structure to
/// <c>EventWriteTransfer</c> as it is; a test pins the size and the bytes. The values come from the
/// <c>[Event]</c> attributes of <see cref="AuditEventSource"/> (<see cref="AuditChannelSchema"/>),
/// so that the descriptor and the manifest generated from the same attributes cannot disagree.
/// <para>
/// <see cref="Id"/> is the Audit Event's identifier; <see cref="Version"/> the version of its payload;
/// <see cref="Channel"/> the channel's value in the manifest (17 for Operational); <see cref="Level"/>
/// the severity as ETW numbers it (2 Error, 3 Warning, 4 Informational); <see cref="Opcode"/> none
/// of ours declares; <see cref="Task"/> the family, which Event Viewer shows as the Task Category.
/// <see cref="Keyword"/> is the channel's keyword bit, which the Event Log service routes by, and the
/// family's keyword, which a subscription selects by, and nothing else: the runtime's own session
/// bits are never set.
/// </para>
/// </remarks>
[StructLayout(LayoutKind.Sequential)]
public readonly record struct AuditEventDescriptor(
    ushort Id,
    byte Version,
    byte Channel,
    byte Level,
    byte Opcode,
    ushort Task,
    ulong Keyword);
