using System.Diagnostics.CodeAnalysis;
using Microsoft.EntityFrameworkCore;

namespace TameMyCerts.Acme.Persistence.Schema;

/// <summary>
/// Reads what schema a database carries, and applies the one these binaries were built for.
/// </summary>
/// <remarks>
/// <para>
/// ADR 0029: applying is the installer's, under the installing administrator's credentials; the
/// ACME Server only ever reads, because the identity it runs as holds data access and no schema
/// rights. The two live together because they are two halves of one contract, and the decision
/// either side takes from them is <see cref="DatabaseSchemaState"/>, which is covered.
/// </para>
/// <para>
/// Migrations are generated for SQL Server, the only provider a deployment uses. The SQLite the
/// fast suite runs on gets its schema from the model, stamped with the same migrations, so that
/// what the ACME Server checks at startup is checked for real there too (ADR 0006, ADR 0010).
/// </para>
/// </remarks>
[ExcludeFromCodeCoverage(Justification =
    "Two calls into EF Core's migrator; the comparison they feed and the decision it drives are covered (ADR 0010).")]
public static class DatabaseSchema
{
    /// <summary>The migrations these binaries carry, oldest first.</summary>
    public static IReadOnlyList<string> Known(AcmeDbContext context) => [.. context.Database.GetMigrations()];

    /// <summary>How the database's schema stands next to these binaries.</summary>
    public static async Task<DatabaseSchemaState> InspectAsync(AcmeDbContext context, CancellationToken cancellationToken) =>
        DatabaseSchemaState.Compare(
            Known(context),
            await context.Database.GetAppliedMigrationsAsync(cancellationToken).ConfigureAwait(false));

    /// <summary>Applies every migration the database is missing. The installer's, never the runtime's.</summary>
    public static Task ApplyAsync(AcmeDbContext context, CancellationToken cancellationToken) =>
        context.Database.MigrateAsync(cancellationToken);
}
