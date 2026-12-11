namespace TameMyCerts.Acme.Persistence.Capacity;

/// <summary>
/// One measurement of the database against its size limit (ADR 0021): what is reported as a
/// percentage, warned about past the warning threshold, and refused at the limit.
/// </summary>
/// <param name="Size">The measurement.</param>
/// <param name="LimitBytes">
/// The limit the database is held to. The Express edition's, ten gigabytes, unless configured
/// otherwise: a licensed edition has none, and a deployment may still want the database bounded
/// on a disk it shares.
/// </param>
/// <param name="WarningFraction">The fraction of the limit past which the level is <see cref="DatabaseCapacityLevel.Warning"/>.</param>
/// <param name="MeasuredAtUtc">When the measurement was taken; it stands until the next one.</param>
public sealed record DatabaseCapacity(
    DatabaseSize Size,
    long LimitBytes,
    double WarningFraction,
    DateTime MeasuredAtUtc)
{
    /// <summary>Used space as a percentage of the limit. Can exceed a hundred: the limit is the ACME Server's, and the engine's may be higher.</summary>
    public double Percentage => Size.UsedBytes * 100.0 / LimitBytes;

    /// <summary>Where the used space stands against the warning threshold and the limit.</summary>
    public DatabaseCapacityLevel Level =>
        Size.UsedBytes >= LimitBytes
            ? DatabaseCapacityLevel.Full
            : Size.UsedBytes >= LimitBytes * WarningFraction
                ? DatabaseCapacityLevel.Warning
                : DatabaseCapacityLevel.Normal;

    /// <summary>Whether the limit is reached, at which point writes that grow the database are refused.</summary>
    public bool IsFull => Level is DatabaseCapacityLevel.Full;
}
