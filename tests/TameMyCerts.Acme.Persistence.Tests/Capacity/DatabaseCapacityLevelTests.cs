using TameMyCerts.Acme.Persistence.Capacity;

namespace TameMyCerts.Acme.Persistence.Tests.Capacity;

/// <summary>
/// The database against its limit (ADR 0021): a percentage, a warning past 80%, and full at
/// the limit. The numbers are the Express edition's unless configured otherwise.
/// </summary>
public sealed class DatabaseCapacityLevelTests
{
    private const long TenGigabytes = 10L * 1024 * 1024 * 1024;
    private static readonly DateTime s_noon = new(2026, 3, 1, 12, 0, 0, DateTimeKind.Utc);

    private static DatabaseCapacity At(long usedBytes, long limitBytes = TenGigabytes, double warningFraction = 0.8) =>
        new(new DatabaseSize(usedBytes, AllocatedBytes: Math.Max(usedBytes, limitBytes / 2)), limitBytes, warningFraction, s_noon);

    [Theory]
    [InlineData(0, 0.0)]
    [InlineData(TenGigabytes / 4, 25.0)]
    [InlineData(TenGigabytes, 100.0)]
    [InlineData(TenGigabytes + TenGigabytes / 10, 110.0)]
    public void Reports_used_space_as_a_percentage_of_the_limit(long usedBytes, double percentage)
    {
        Assert.Equal(percentage, At(usedBytes).Percentage, precision: 6);
    }

    [Theory]
    [InlineData(0, DatabaseCapacityLevel.Normal)]
    [InlineData(TenGigabytes * 8 / 10 - 1, DatabaseCapacityLevel.Normal)]
    [InlineData(TenGigabytes * 8 / 10, DatabaseCapacityLevel.Warning)]
    [InlineData(TenGigabytes - 1, DatabaseCapacityLevel.Warning)]
    [InlineData(TenGigabytes, DatabaseCapacityLevel.Full)]
    [InlineData(TenGigabytes * 2, DatabaseCapacityLevel.Full)]
    public void Warns_from_eighty_percent_and_is_full_from_the_limit(long usedBytes, DatabaseCapacityLevel level)
    {
        DatabaseCapacity capacity = At(usedBytes);

        Assert.Equal(level, capacity.Level);
        Assert.Equal(level is DatabaseCapacityLevel.Full, capacity.IsFull);
    }

    [Fact]
    public void The_limit_and_the_warning_threshold_are_whatever_was_configured()
    {
        // A licensed edition has no limit of its own; the configured one is the ACME Server's.
        Assert.Equal(DatabaseCapacityLevel.Warning, At(usedBytes: 50, limitBytes: 100, warningFraction: 0.5).Level);
        Assert.Equal(DatabaseCapacityLevel.Normal, At(usedBytes: 49, limitBytes: 100, warningFraction: 0.5).Level);
        Assert.Equal(DatabaseCapacityLevel.Full, At(usedBytes: 100, limitBytes: 100, warningFraction: 0.5).Level);
    }

    [Fact]
    public void Used_space_is_what_is_measured_and_the_files_size_is_not()
    {
        // A file the retention sweep has emptied has room in it; its size on disk only grows.
        DatabaseCapacity capacity = new(
            new DatabaseSize(UsedBytes: TenGigabytes / 10, AllocatedBytes: TenGigabytes),
            TenGigabytes,
            WarningFraction: 0.8,
            s_noon);

        Assert.Equal(10.0, capacity.Percentage, precision: 6);
        Assert.Equal(DatabaseCapacityLevel.Normal, capacity.Level);
    }
}
