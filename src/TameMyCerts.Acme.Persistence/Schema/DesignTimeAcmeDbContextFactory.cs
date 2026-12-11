using System.Diagnostics.CodeAnalysis;
using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Design;

namespace TameMyCerts.Acme.Persistence.Schema;

/// <summary>
/// How <c>dotnet ef</c> gets a context to compare the model against, so that adding a migration
/// needs this project alone and never boots the ACME Server.
/// </summary>
/// <remarks>
/// Migrations are generated for SQL Server, which is the only provider the product is deployed on
/// (ADR 0029); SQLite is a test provider and the model stays provider-neutral for it (ADR 0006).
/// The connection string is never connected to: generating a migration reads the model, not a
/// database.
/// </remarks>
[ExcludeFromCodeCoverage(Justification = "Design-time only: it hands dotnet ef a context and decides nothing (ADR 0010).")]
public sealed class DesignTimeAcmeDbContextFactory : IDesignTimeDbContextFactory<AcmeDbContext>
{
    /// <inheritdoc/>
    public AcmeDbContext CreateDbContext(string[] args)
    {
        DbContextOptionsBuilder<AcmeDbContext> options = new();
        options.UseSqlServer("Server=(local);Database=TameMyCertsAcme;Integrated Security=true;Encrypt=true");

        return new AcmeDbContext(options.Options);
    }
}
