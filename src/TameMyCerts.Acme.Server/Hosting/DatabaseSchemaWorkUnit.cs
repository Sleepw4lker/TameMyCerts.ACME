using TameMyCerts.Acme.Domain.BackgroundWork;

namespace TameMyCerts.Acme.Server.Hosting;

/// <summary>
/// Asks the database again what schema it carries, every background cycle, until it has answered
/// once (ADR 0029). Once it has, the unit does nothing and reports <see cref="BackgroundWorkUnitRun.NotDue"/>.
/// </summary>
/// <remarks>
/// A database that still cannot be reached fails nothing here: the outage is the database
/// capacity unit's to report, and readiness already shows the schema unchecked.
/// </remarks>
public sealed class DatabaseSchemaWorkUnit(DatabaseSchemaCheck check) : IBackgroundWorkUnit
{
    /// <inheritdoc/>
    public string Name => "Database schema";

    /// <inheritdoc/>
    public async Task<BackgroundWorkUnitRun> RunAsync(CancellationToken cancellationToken) =>
        // Stryker disable once Boolean: no synchronization context here, so ConfigureAwait(true) is equivalent
        await check.CheckAgainAsync(cancellationToken).ConfigureAwait(false)
            ? BackgroundWorkUnitRun.Ran
            : BackgroundWorkUnitRun.NotDue;
}
