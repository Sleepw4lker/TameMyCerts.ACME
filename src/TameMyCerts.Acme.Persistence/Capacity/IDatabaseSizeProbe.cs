namespace TameMyCerts.Acme.Persistence.Capacity;

/// <summary>
/// Measures the database: a port, because how big a database is is a question for the engine
/// holding it, which the model says nothing about (ADR 0006). SQL Server answers it from its
/// catalog in a deployment; a fake answers it in tests.
/// </summary>
public interface IDatabaseSizeProbe
{
    /// <summary>The space the database's data files use and have allocated, as the engine reports it now.</summary>
    Task<DatabaseSize> MeasureAsync(CancellationToken cancellationToken);
}
