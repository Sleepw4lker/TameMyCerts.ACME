namespace TameMyCerts.Acme.Server.Capacity;

/// <summary>The size limit the database is held to, and where the warning starts (ADR 0021).</summary>
public sealed class DatabaseCapacityOptions
{
    /// <summary>The configuration section these options are bound from.</summary>
    public const string SectionName = "Acme:Database";

    /// <summary>The Express edition's limit on a database's data files: ten gigabytes.</summary>
    public const long ExpressEditionSizeLimitBytes = 10L * 1024 * 1024 * 1024;

    /// <summary>
    /// The default limit: 90% of the Express edition's cap, nine gigabytes. Full has to be reached
    /// while the engine still has pages left for the nonces, revocations and Challenge updates
    /// that go on being written at Full; a limit equal to the cap is reached, if ever, only when
    /// the engine already refuses every insert.
    /// </summary>
    public const long DefaultSizeLimitBytes = ExpressEditionSizeLimitBytes / 10 * 9;

    /// <summary>
    /// The limit, in bytes of used space. <see cref="DefaultSizeLimitBytes"/> unless set, a fixed
    /// value: nothing is derived from the edition connected to. A licensed edition has no cap of
    /// its own, and a deployment may still want the database bounded on the disk it shares with
    /// the Diagnostic Log. Set it to at most 90% of the engine's cap.
    /// </summary>
    public long SizeLimitBytes { get; set; } = DefaultSizeLimitBytes;

    /// <summary>The fraction of the limit past which an administrator is warned. Eighty percent.</summary>
    public double WarningFraction { get; set; } = 0.8;
}
