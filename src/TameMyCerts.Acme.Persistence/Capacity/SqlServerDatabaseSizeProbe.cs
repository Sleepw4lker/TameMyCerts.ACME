using System.Diagnostics.CodeAnalysis;
using Microsoft.EntityFrameworkCore;

namespace TameMyCerts.Acme.Persistence.Capacity;

/// <summary>
/// Measures the database from SQL Server's own catalog: the data files' used and allocated pages,
/// which is what the Express edition's limit is a limit on.
/// </summary>
/// <remarks>
/// <see cref="Microsoft.EntityFrameworkCore.Infrastructure.DatabaseFacade" /> is asked directly,
/// because the question is about the database rather than anything in the model. The catalog
/// view and the file property need nothing beyond membership in the database's public role, so
/// the Enrollment Identity, which holds data access only, can ask. The adapter over the catalog
/// (ADR 0010): one query, nothing decided.
/// </remarks>
[ExcludeFromCodeCoverage(Justification =
    "One catalog query over the database facade and decides nothing; what is done with the answer is covered (ADR 0010).")]
public sealed class SqlServerDatabaseSizeProbe(AcmeDbContext database) : IDatabaseSizeProbe
{
    // Pages are 8 KB. Type 0 is the data files; the log is type 1 and deliberately not counted.
    private const string Query =
        "SELECT " +
        "CAST(SUM(CAST(FILEPROPERTY(name, 'SpaceUsed') AS bigint)) * 8192 AS bigint) AS UsedBytes, " +
        "CAST(SUM(CAST(size AS bigint)) * 8192 AS bigint) AS AllocatedBytes " +
        "FROM sys.database_files WHERE type = 0";

    /// <inheritdoc/>
    public async Task<DatabaseSize> MeasureAsync(CancellationToken cancellationToken)
    {
        Measurement row = await database.Database
            .SqlQueryRaw<Measurement>(Query)
            .SingleAsync(cancellationToken)
            .ConfigureAwait(false);

        return new DatabaseSize(row.UsedBytes, row.AllocatedBytes);
    }

    private sealed class Measurement
    {
        public long UsedBytes { get; set; }

        public long AllocatedBytes { get; set; }
    }
}
