using System.Buffers.Binary;

namespace TameMyCerts.Acme.DirectoryServices.Discovery;

/// <summary>
/// The <c>PKI_PERIOD</c> encoding of the Certificate Template duration attributes
/// (<c>pKIOverlapPeriod</c>, <c>pKIExpirationPeriod</c>): eight bytes, a little-endian signed
/// count of 100-nanosecond intervals, stored negated — six weeks is <c>-36288000000000</c>.
/// </summary>
public static class PkiPeriod
{
    /// <summary>
    /// The longest period read as usable: a thousand years. Longer than any certificate is issued
    /// for, and short enough that the dates worked out from it — a Renewal Window's start, the
    /// Readiness Report's now plus validity plus Renewal Period — stay within the calendar.
    /// </summary>
    public static readonly TimeSpan Longest = TimeSpan.FromDays(365_250);

    private const int Length = 8;

    /// <summary>
    /// Reads a period, or returns false when the directory returned nothing, the wrong number of
    /// bytes, a value that is not a negated duration, or one longer than <see cref="Longest"/>.
    /// </summary>
    public static bool TryDecode(byte[]? value, out TimeSpan period)
    {
        if (value is not { Length: Length })
        {
            period = TimeSpan.Zero;
            return false;
        }

        long negatedTicks = BinaryPrimitives.ReadInt64LittleEndian(value);

        // Compared before negating: long.MinValue has no positive counterpart, and negated it
        // stays negative.
        if (negatedTicks > 0 || negatedTicks < -Longest.Ticks)
        {
            period = TimeSpan.Zero;
            return false;
        }

        period = TimeSpan.FromTicks(-negatedTicks);
        return true;
    }
}
