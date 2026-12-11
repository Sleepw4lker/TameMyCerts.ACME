namespace TameMyCerts.Acme.Domain.Issuance;

/// <summary>A call to a Certification Authority that holds a place in <see cref="CertificationAuthorityCallLimit"/>.</summary>
/// <param name="configurationString">The Certification Authority it is to, by its configuration string.</param>
/// <param name="startedAt">When it took its place.</param>
/// <param name="startedTimestamp">The clock's <see cref="TimeProvider.GetTimestamp"/> when it took its place.</param>
/// <remarks>
/// A class rather than a record: two calls taken at the same moment to the same Certification
/// Authority are still two calls, and the one that ends must leave the other in place.
/// </remarks>
public sealed class CallInFlight(string configurationString, DateTimeOffset startedAt, long startedTimestamp)
{
    /// <summary>The Certification Authority the call is to, by its configuration string.</summary>
    public string ConfigurationString { get; } = configurationString;

    /// <summary>When the call took its place: for display, never to measure how long it has been in flight.</summary>
    public DateTimeOffset StartedAt { get; } = startedAt;

    /// <summary>
    /// The clock's monotonic timestamp when the call took its place, which
    /// <see cref="TimeProvider.GetElapsedTime(long)"/> measures how long it has been in flight from,
    /// so that a clock set back does not make a hung call look young.
    /// </summary>
    public long StartedTimestamp { get; } = startedTimestamp;
}
