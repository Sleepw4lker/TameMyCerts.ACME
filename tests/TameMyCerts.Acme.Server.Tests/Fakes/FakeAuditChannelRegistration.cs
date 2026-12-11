using TameMyCerts.Acme.Server.Auditing;

namespace TameMyCerts.Acme.Server.Tests.Fakes;

/// <summary>Stands in for the Event Log service's answer about the channel's registration.</summary>
public sealed class FakeAuditChannelRegistration : IAuditChannelRegistration
{
    public AuditChannelRegistrationStatus Status { get; set; } = AuditChannelRegistrationStatus.Usable;

    /// <summary>What the Event Log service says of the Admin channel.</summary>
    public AuditChannelRegistrationStatus AdminStatus { get; set; } = AuditChannelRegistrationStatus.Usable with { Channel = AuditChannel.AdminChannelName };

    /// <summary>Set to make the inspection of the Admin channel fail.</summary>
    public Exception? AdminFailure { get; set; }

    /// <summary>Set to make the inspection itself fail, the way an Event Log service that is not running would.</summary>
    public Exception? Failure { get; set; }

    /// <summary>How far back the channel reaches. Null is a channel holding no Audit Events yet.</summary>
    public DateTimeOffset? OldestEvent { get; set; }

    /// <summary>What the channel occupies of the 256 MB the installer sizes it to.</summary>
    public long UsedBytes { get; set; }

    public long MaximumBytes { get; set; } = 256L * 1024 * 1024;

    /// <summary>Set to make reading the channel's occupancy fail.</summary>
    public Exception? ReadFailure { get; set; }

    /// <summary>Run while the occupancy is read, as the time an Event Log query takes.</summary>
    public Action? ReadingOccupancy { get; set; }

    public int Inspections { get; private set; }

    public AuditChannelRegistrationStatus Inspect()
    {
        Inspections++;

        if (Failure is not null)
        {
            throw Failure;
        }

        return Status;
    }

    public AuditChannelRegistrationStatus InspectAdminChannel() =>
        AdminFailure is null ? AdminStatus : throw AdminFailure;

    public AuditChannelOccupancy InspectOccupancy()
    {
        ReadingOccupancy?.Invoke();

        return ReadFailure is null
            ? new AuditChannelOccupancy(OldestEvent, UsedBytes, MaximumBytes)
            : throw ReadFailure;
    }
}
