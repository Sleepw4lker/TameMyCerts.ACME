using Microsoft.EntityFrameworkCore;
using TameMyCerts.Acme.Persistence.Capacity;
using TameMyCerts.Acme.Tests;

namespace TameMyCerts.Acme.Persistence.Tests.Capacity;

/// <summary>
/// The measurement itself, on the server the CI tier provides: the probe is an adapter and
/// carries no logic, but the catalog query it asks has to be one SQL Server answers under the
/// rights the Enrollment Identity holds.
/// </summary>
public sealed class SqlServerDatabaseSizeProbeTests
{
    [Fact]
    public async Task Measures_the_data_files_used_and_allocated_bytes()
    {
        Assert.SkipWhen(TestDatabaseConnection.SqlServer is null, "Set " + TestDatabaseConnection.SqlServerVariable + " to run against SQL Server.");

        using var database = TestDatabaseConnection.Open();
        DbContextOptionsBuilder<AcmeDbContext> options = new();
        database.Configure(options);
        await using AcmeDbContext context = new(options.Options);
        database.CreateSchema(context);

        DatabaseSize size = await new SqlServerDatabaseSizeProbe(context).MeasureAsync(TestContext.Current.CancellationToken);

        // A fresh database with its schema is a few megabytes of file with a fraction in use;
        // both are whole pages.
        Assert.InRange(size.UsedBytes, 8192, size.AllocatedBytes);
        Assert.Equal(0, size.UsedBytes % 8192);
        Assert.Equal(0, size.AllocatedBytes % 8192);
    }
}
