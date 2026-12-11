namespace TameMyCerts.Acme.Server.Auditing;

/// <summary>
/// What the Event Log service says about the audit channel on this host: whether it and its
/// provider are registered — the installer's job (ADR 0023), checked at startup so that a missing
/// step is a loud deployment error rather than a per-request surprise — and how much of it is in
/// use, which is what wrap pressure is read from (ADR 0028).
/// </summary>
public interface IAuditChannelRegistration
{
    /// <summary>
    /// Whether the provider is registered and the channel exists and is enabled. A channel that
    /// does not exist is a finding, not a failure.
    /// </summary>
    AuditChannelRegistrationStatus Inspect();

    /// <summary>
    /// The same of the Admin channel, <c>TameMyCerts-ACME/Admin</c>: whether the provider is linked
    /// to it and it exists and is enabled (ADR 0009).
    /// </summary>
    AuditChannelRegistrationStatus InspectAdminChannel();

    /// <summary>
    /// How full the channel is and how far back it still reaches. Fails the way the Event Log
    /// service does when the channel cannot be read at all.
    /// </summary>
    AuditChannelOccupancy InspectOccupancy();
}

/// <summary>
/// How much of the audit channel is in use, and how far back the trail on this host still goes.
/// </summary>
/// <param name="OldestEventWrittenAt">When the oldest Audit Event still in the channel was written; null when it holds none.</param>
/// <param name="UsedBytes">What the channel occupies on disk.</param>
/// <param name="MaximumBytes">What it is allowed to occupy, at which point it starts overwriting its oldest events.</param>
public sealed record AuditChannelOccupancy(DateTimeOffset? OldestEventWrittenAt, long UsedBytes, long MaximumBytes)
{
    /// <summary>
    /// The fraction of its maximum at which a channel is taken to be discarding events. Not one:
    /// a channel that is overwriting sits a little under its maximum rather than exactly at it,
    /// because it is trimmed in blocks as it wraps.
    /// </summary>
    public const double AtCapacityFraction = 0.9;

    /// <summary>
    /// Whether the channel is full, so an oldest event that is young means events are being
    /// discarded rather than that this deployment is young. A maximum nobody could read is not
    /// treated as full.
    /// </summary>
    public bool IsAtCapacity => MaximumBytes > 0 && UsedBytes >= MaximumBytes * AtCapacityFraction;

    /// <summary>
    /// Wrap Pressure: the channel is full and reaches back less than <paramref name="minimumRetention"/>,
    /// so it is discarding Audit Events. Both halves are needed: a young oldest event in a channel with
    /// room to spare is a young deployment, or one whose trail was exported and cleared.
    /// </summary>
    /// <param name="retention">How far back the channel reaches: the age of its oldest event.</param>
    /// <param name="minimumRetention">How far back it is expected to reach.</param>
    public bool IsUnderWrapPressure(TimeSpan retention, TimeSpan minimumRetention) => IsAtCapacity && retention < minimumRetention;
}

/// <summary>What the inspection found. Every flag true means Audit Events will land where they should.</summary>
/// <param name="ProviderRegistered">Whether the provider is registered with a link to the channel.</param>
/// <param name="ChannelExists">Whether the channel exists.</param>
/// <param name="ChannelEnabled">Whether the channel is enabled.</param>
public sealed record AuditChannelRegistrationStatus(bool ProviderRegistered, bool ChannelExists, bool ChannelEnabled)
{
    /// <summary>The channel inspected: the audit channel unless said otherwise.</summary>
    public string Channel { get; init; } = AuditChannel.ChannelName;

    /// <summary>Whether Audit Events written now reach the channel.</summary>
    public bool IsUsable => ProviderRegistered && ChannelExists && ChannelEnabled;

    /// <summary>A registration with nothing wrong.</summary>
    public static AuditChannelRegistrationStatus Usable { get; } = new(true, true, true);

    /// <summary>What is wrong, in the words of the documentation, or empty when nothing is.</summary>
    public string Describe()
    {
        List<string> problems = [];

        if (!ProviderRegistered)
        {
            problems.Add($"the provider {AuditChannel.ProviderName} is not registered");
        }

        if (!ChannelExists)
        {
            problems.Add($"the channel {Channel} does not exist");
        }
        else if (!ChannelEnabled)
        {
            problems.Add($"the channel {Channel} is disabled");
        }

        return string.Join("; ", problems);
    }
}
