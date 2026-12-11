using System.ComponentModel;
using System.Diagnostics.Tracing;
using TameMyCerts.Acme.Domain.Auditing;

namespace TameMyCerts.Acme.Server.Auditing;

/// <summary>
/// Writes one event of the provider to its channel, for both sinks: <see cref="EventLogAuditSink"/>
/// for Audit Events and <see cref="EventLogAdminEventSink"/> for Admin Events. The event is looked up
/// in the schema by its identifier and must be declared for the sink's channel; its fields are
/// matched by name, parsed to the declared type and laid out as the manifest template has them
/// (ADR 0027).
/// </summary>
/// <remarks>
/// A write is refused, loudly, when nothing is listening (an ETW write with no session enabled is
/// a silent success, which is exactly what an unregistered or disabled channel looks like), when
/// the event is not one the provider declares for that channel, or when its fields are not the ones
/// declared: the channel would otherwise render a payload of the wrong shape as garbage, or nothing.
/// </remarks>
public static class ProviderEventWriter
{
    /// <summary>Writes the event, its fields already normalised by <see cref="AuditEventValidation"/>.</summary>
    /// <param name="transport">The provider's registration with Event Tracing for Windows.</param>
    /// <param name="channel">The channel the sink writes to, which the event must be declared for.</param>
    /// <param name="kind">What the event is called in a refusal: <c>Audit Event</c> or <c>Admin Event</c>.</param>
    /// <param name="id">The event's identifier.</param>
    /// <param name="name">The event's name.</param>
    /// <param name="fields">The event's fields, normalised.</param>
    /// <exception cref="ArgumentException">
    /// The event is not one the provider declares for the channel, or its fields are not the ones declared.
    /// </exception>
    /// <exception cref="InvalidOperationException">Nothing is listening to the channel.</exception>
    /// <exception cref="Win32Exception">Event Tracing for Windows refused the write.</exception>
    public static void Write(
        IAuditEventTransport transport,
        EventChannel channel,
        string kind,
        int id,
        string name,
        IReadOnlyList<AuditField> fields)
    {
        AuditChannelEvent declared = AuditChannelSchema.Find(id)
            ?? throw new ArgumentException($"{kind} {id} {name} is not declared by the provider.", nameof(id));

        if (declared.Channel != channel)
        {
            throw new ArgumentException(
                $"{kind} {id} {name} is declared for the {declared.Channel} channel, not the {channel} channel.",
                nameof(id));
        }

        if (fields.Count != declared.FieldNames.Count)
        {
            throw new ArgumentException(
                $"{kind} {id} {name} carries {fields.Count} fields; the channel declares {declared.FieldNames.Count}.",
                nameof(fields));
        }

        object[] values = new object[declared.FieldNames.Count];

        for (int index = 0; index < values.Length; index++)
        {
            string value = fields.FirstOrDefault(field => string.Equals(field.Name, declared.FieldNames[index], StringComparison.Ordinal))?.Value
                ?? throw new ArgumentException(
                    $"{kind} {id} {name} carries no field {declared.FieldNames[index]}, which the channel declares.",
                    nameof(fields));
            values[index] = AuditFieldValues.Parse(declared.FieldTypes[index], value);
        }

        string channelName = channel == EventChannel.Admin ? AuditChannel.AdminChannelName : AuditChannel.ChannelName;

        if (!transport.IsEnabled(declared.Descriptor))
        {
            throw new InvalidOperationException(
                $"Nothing is listening to the provider {AuditChannel.ProviderName}: the channel {channelName} is not " +
                "registered or not enabled, and the event would be silently dropped.");
        }

        uint status = transport.Write(declared.Descriptor, AuditPayloadEncoding.Encode(declared.FieldTypes, values));

        if (status != 0)
        {
            throw new Win32Exception(
                (int)status,
                $"Writing {kind} {id} {name} to the channel {channelName} failed.");
        }
    }
}
