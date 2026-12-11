using System.Data;
using System.Diagnostics.CodeAnalysis;
using Microsoft.Data.SqlClient;
using Microsoft.EntityFrameworkCore;
using TameMyCerts.Acme.Domain.BackgroundWork;

namespace TameMyCerts.Acme.Persistence.SqlServer;

/// <summary>
/// Takes an application lock on the ACME Server's database, which every node of a farm shares:
/// <c>sp_getapplock</c>, exclusive, owned by a session of its own and with a timeout of zero, so
/// that a node finding it held is told so at once rather than waiting.
/// </summary>
/// <remarks>
/// The session is a connection of its own, opened from the context's connection string without
/// pooling, so that the lock is independent of whatever the work unit does with its context, and
/// ends with the session even if the release cannot be sent: a pooled connection would keep the
/// session, and with it the lock, after it was closed. <c>sp_getapplock</c> needs nothing beyond
/// membership in the database's public role, so the Enrollment Identity, which holds data access
/// only, can call it. The adapter over the procedure (ADR 0010): two calls, nothing decided.
/// </remarks>
[ExcludeFromCodeCoverage(Justification =
    "Takes and releases one application lock over SqlClient and decides nothing; the cycle that asks for it is covered (ADR 0010).")]
public sealed class SqlServerWorkUnitLock(AcmeDbContext database) : IWorkUnitLock
{
    /// <inheritdoc/>
    public async Task<IAsyncDisposable?> TryAcquireAsync(string resource, CancellationToken cancellationToken)
    {
        SqlConnectionStringBuilder connectionString = new(database.Database.GetConnectionString()) { Pooling = false };
        SqlConnection session = new(connectionString.ConnectionString);

        try
        {
            await session.OpenAsync(cancellationToken).ConfigureAwait(false);

            // 0 is granted at once and 1 granted after a wait, which a timeout of zero never has;
            // anything below zero is not granted.
            if (await CallAsync(session, "sp_getapplock", resource, cancellationToken, ("@LockMode", "Exclusive"), ("@LockTimeout", 0))
                .ConfigureAwait(false) >= 0)
            {
                return new Held(session, resource);
            }
        }
        catch
        {
            await session.DisposeAsync().ConfigureAwait(false);
            throw;
        }

        await session.DisposeAsync().ConfigureAwait(false);

        return null;
    }

    [SuppressMessage("Security", "CA2100:Review SQL queries for security vulnerabilities", Justification =
        "The command is a stored procedure call, and its name is one of the two literals in this class, sp_getapplock " +
        "and sp_releaseapplock (ADR 0005). The lock's resource name and every other value go in as parameters.")]
    private static async Task<int> CallAsync(
        SqlConnection session,
        string procedure,
        string resource,
        CancellationToken cancellationToken,
        params (string Name, object Value)[] parameters)
    {
        await using SqlCommand command = session.CreateCommand();
        command.CommandText = procedure;
        command.CommandType = CommandType.StoredProcedure;
        command.Parameters.Add(new SqlParameter("@Resource", SqlDbType.NVarChar, 255) { Value = resource });
        command.Parameters.Add(new SqlParameter("@LockOwner", SqlDbType.VarChar, 32) { Value = "Session" });

        foreach ((string name, object value) in parameters)
        {
            command.Parameters.AddWithValue(name, value);
        }

        SqlParameter result = command.Parameters.Add(new SqlParameter { Direction = ParameterDirection.ReturnValue, SqlDbType = SqlDbType.Int });
        await command.ExecuteNonQueryAsync(cancellationToken).ConfigureAwait(false);

        return (int)result.Value;
    }

    private sealed class Held(SqlConnection session, string resource) : IAsyncDisposable
    {
        public async ValueTask DisposeAsync()
        {
            // Closing the session would release the lock as well; releasing it first says so.
            try
            {
                await CallAsync(session, "sp_releaseapplock", resource, CancellationToken.None).ConfigureAwait(false);
            }
            finally
            {
                await session.DisposeAsync().ConfigureAwait(false);
            }
        }
    }
}
