using System.Diagnostics.Tracing;
using System.Reflection;

namespace TameMyCerts.Acme.Server.Auditing;

/// <summary>
/// The channel's schema as <see cref="AuditEventSource"/> declares it, read once by reflection:
/// what the sink dispatches by and writes with, and what the tests hold the domain's scheme, the
/// committed manifest and the documented table to. Nothing is written by hand a second time: the
/// descriptor of each event is built from the same <c>[Event]</c> attributes the manifest is
/// generated from (ADR 0027).
/// </summary>
public static class AuditChannelSchema
{
    /// <summary>
    /// The keyword bit the Event Log service routes an event to the Operational channel by. The
    /// manifest builder gives the first channel of a provider, in the order of the events that
    /// name it, the top bit and every further one the next lower; the Audit Events come first. A
    /// test holds the constant to what the runtime emits.
    /// </summary>
    public const ulong OperationalChannelKeyword = 0x8000000000000000UL;

    /// <summary>
    /// The keyword bit the Event Log service routes an event to the Admin channel by: the next lower
    /// bit, the Admin Events being declared after every Audit Event. A test holds it to the runtime.
    /// </summary>
    public const ulong AdminChannelKeyword = 0x4000000000000000UL;

    private static readonly Dictionary<EventChannel, ulong> s_channelKeywords = new()
    {
        [EventChannel.Operational] = OperationalChannelKeyword,
        [EventChannel.Admin] = AdminChannelKeyword,
    };

    /// <summary>Every event the provider declares, in identifier order.</summary>
    public static IReadOnlyList<AuditChannelEvent> Events { get; } =
    [
        .. typeof(AuditEventSource)
            .GetMethods(BindingFlags.Public | BindingFlags.Instance | BindingFlags.DeclaredOnly)
            // Every public method of the provider is an event with a message; the runtime treats an
            // unattributed one as an event anyway, and a test checks that each message is a template.
            .Select(method => (Method: method, Attribute: method.GetCustomAttribute<EventAttribute>()!))
            .Select(pair => new AuditChannelEvent(
                pair.Attribute.EventId,
                pair.Method.Name,
                pair.Attribute.Version,
                pair.Attribute.Level,
                pair.Attribute.Channel,
                pair.Attribute.Message!,
                [.. pair.Method.GetParameters().Select(parameter => parameter.Name!)],
                [.. pair.Method.GetParameters().Select(parameter => parameter.ParameterType)],
                Describe(pair.Attribute)))
            .OrderBy(entry => entry.Id),
    ];

    private static readonly Dictionary<int, AuditChannelEvent> s_byId = Events.ToDictionary(entry => entry.Id);

    /// <summary>The declared event with that identifier, or null when the provider declares none.</summary>
    public static AuditChannelEvent? Find(int id) => s_byId.GetValueOrDefault(id);

    /// <summary>The declared events that go to one channel, in identifier order.</summary>
    public static IReadOnlyList<AuditChannelEvent> In(EventChannel channel) => [.. Events.Where(declared => declared.Channel == channel)];

    /// <summary>
    /// The descriptor an event is written with: the attribute's identifier, version, channel, level,
    /// opcode and task as they are, and the keyword as the channel's bit and the family's, exactly.
    /// A channel the table does not know throws, as the runtime's manifest builder would number it
    /// differently.
    /// </summary>
    private static AuditEventDescriptor Describe(EventAttribute attribute) => new(
        (ushort)attribute.EventId,
        attribute.Version,
        (byte)attribute.Channel,
        (byte)attribute.Level,
        (byte)attribute.Opcode,
        (ushort)attribute.Task,
        (ulong)attribute.Keywords | s_channelKeywords[attribute.Channel]);
}

/// <summary>One event as the provider declares it, the channel it goes to, and the descriptor it is written with.</summary>
public sealed record AuditChannelEvent(
    int Id,
    string Name,
    byte Version,
    EventLevel Level,
    EventChannel Channel,
    string Message,
    IReadOnlyList<string> FieldNames,
    IReadOnlyList<Type> FieldTypes,
    AuditEventDescriptor Descriptor);
