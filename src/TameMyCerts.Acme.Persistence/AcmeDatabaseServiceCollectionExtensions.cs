using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using TameMyCerts.Acme.Persistence.SqlServer;

namespace TameMyCerts.Acme.Persistence;

/// <summary>Registers the ACME Server's database, so that the provider stays this project's concern.</summary>
public static class AcmeDatabaseServiceCollectionExtensions
{
    /// <summary>
    /// Registers <see cref="AcmeDbContext"/> on SQL Server, connecting with the connection string
    /// the given function reads from the services when a context is created, with the command
    /// timeout and the pool size the ACME Server is sized for wherever the string leaves them out
    /// (<see cref="SqlServerConnectionString.WithDefaults"/>). No execution strategy is set: what is
    /// retried, and only once, is a deadlocked read or single conditional write
    /// (<see cref="DeadlockRetryInterceptor"/>, ADR 0119).
    /// </summary>
    public static IServiceCollection AddAcmeDatabase(
        this IServiceCollection services,
        Func<IServiceProvider, string> connectionString) =>
        services.AddDbContext<AcmeDbContext>((provider, builder) =>
            builder.UseSqlServer(SqlServerConnectionString.WithDefaults(connectionString(provider))));
}
