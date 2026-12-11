using System.Diagnostics.CodeAnalysis;
using System.Diagnostics.Eventing.Reader;

namespace TameMyCerts.Acme.Server.Auditing;

/// <summary>
/// Reads the registration from the Event Log service: the provider's metadata, and the channel's
/// configuration. An adapter with no logic of its own, excluded from coverage (ADR 0010).
/// </summary>
[ExcludeFromCodeCoverage(Justification =
    "Asks the Windows Event Log service whether the channel is registered; a fake stands in for it in tests (ADR 0010).")]
public sealed class EventLogAuditChannelRegistration : IAuditChannelRegistration
{
    /// <inheritdoc/>
    public AuditChannelRegistrationStatus Inspect() => Inspect(AuditChannel.ChannelName);

    /// <inheritdoc/>
    public AuditChannelRegistrationStatus InspectAdminChannel() => Inspect(AuditChannel.AdminChannelName);

    private static AuditChannelRegistrationStatus Inspect(string channelName)
    {
        bool providerRegistered;
        bool channelExists;
        bool channelEnabled;

        try
        {
            using ProviderMetadata provider = new(AuditChannel.ProviderName);
            providerRegistered = provider.LogLinks.Any(link => string.Equals(link.LogName, channelName, StringComparison.OrdinalIgnoreCase));
        }
        catch (EventLogException)
        {
            providerRegistered = false;
        }

        try
        {
            using EventLogConfiguration channel = new(channelName);
            channelExists = true;
            channelEnabled = channel.IsEnabled;
        }
        catch (EventLogNotFoundException)
        {
            channelExists = false;
            channelEnabled = false;
        }

        return new AuditChannelRegistrationStatus(providerRegistered, channelExists, channelEnabled) { Channel = channelName };
    }

    /// <summary>
    /// The channel's size against its maximum, and the first record it hands out, which is its
    /// oldest: a channel that overwrites as needed drops from that end, so that record's age is
    /// how far back the audit trail on this host still reaches. The reader stops at the first
    /// record, so the size of the channel does not matter to the cost of this.
    /// </summary>
    public AuditChannelOccupancy InspectOccupancy()
    {
        using EventLogConfiguration channel = new(AuditChannel.ChannelName);
        EventLogInformation information = EventLogSession.GlobalSession.GetLogInformation(
            AuditChannel.ChannelName,
            PathType.LogName);

        using EventLogReader reader = new(new EventLogQuery(AuditChannel.ChannelName, PathType.LogName));
        using EventRecord? oldest = reader.ReadEvent();

        return new AuditChannelOccupancy(
            oldest?.TimeCreated is DateTime written ? new DateTimeOffset(written.ToUniversalTime(), TimeSpan.Zero) : null,
            information.FileSize ?? 0,
            channel.MaximumSizeInBytes);
    }
}
