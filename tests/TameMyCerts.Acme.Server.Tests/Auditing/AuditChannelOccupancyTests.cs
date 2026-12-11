using TameMyCerts.Acme.Server.Auditing;

namespace TameMyCerts.Acme.Server.Tests.Auditing;

/// <summary>
/// A channel counts as full from nine tenths of its maximum on, because one that is overwriting
/// sits a little under its maximum rather than exactly at it.
/// </summary>
public sealed class AuditChannelOccupancyTests
{
    [Theory]
    [InlineData(899, 1000, false)]
    [InlineData(900, 1000, true)]
    [InlineData(1000, 1000, true)]
    [InlineData(0, 0, false)]
    public void A_channel_is_at_capacity_from_nine_tenths_of_its_maximum_on(long usedBytes, long maximumBytes, bool atCapacity)
    {
        AuditChannelOccupancy occupancy = new(OldestEventWrittenAt: null, usedBytes, maximumBytes);

        Assert.Equal(atCapacity, occupancy.IsAtCapacity);
    }
}
