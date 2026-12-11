using TameMyCerts.Acme.Persistence.Capacity;

namespace TameMyCerts.Acme.Server.Tests.Fakes;

/// <summary>
/// Stands in for SQL Server's catalog: the database is whatever size a test says it is. Ten
/// gigabytes cannot be written in a test, and the measurement is the adapter's; what is done
/// with it is what is tested.
/// </summary>
public sealed class FakeDatabaseSizeProbe : IDatabaseSizeProbe
{
    public long UsedBytes { get; set; }

    public long AllocatedBytes { get; set; } = 64 * 1024 * 1024;

    /// <summary>Set to make the measurement fail, the way an unreachable database would.</summary>
    public Exception? Failure { get; set; }

    public Task<DatabaseSize> MeasureAsync(CancellationToken cancellationToken) =>
        Failure is null
            ? Task.FromResult(new DatabaseSize(UsedBytes, Math.Max(UsedBytes, AllocatedBytes)))
            : Task.FromException<DatabaseSize>(Failure);
}
