using TameMyCerts.Acme.Persistence;
using TameMyCerts.Acme.Persistence.Schema;

namespace TameMyCerts.Acme.Server.Hosting;

/// <summary>
/// Asks the database what schema it carries, and refuses to serve against one these binaries
/// were not built for: at startup, and again every background cycle for as long as the database
/// has not answered.
/// </summary>
/// <remarks>
/// <para>
/// ADR 0029: the schema changes at install time, under the installing administrator's credentials.
/// Nothing migrates here, and nothing could: the identity the ACME Server runs as holds data
/// access only. So the check is the whole of the runtime's part in it. A mismatch is a deployment
/// error, and the honest thing to do with one is to stop, loudly, before a single client is told
/// something that turns out not to be true. The alternative is worse than an outage: an Order
/// accepted against a table that is not there fails at finalization, after the CA may already
/// have issued (ADR 0061).
/// </para>
/// <para>
/// A database that cannot be reached is not a mismatch. It is an outage, which readiness reports
/// and which heals on its own (ADR 0028), and refusing to start over one would have IIS restart
/// the application pool in a loop for as long as it lasted. So the ACME Server starts, readiness
/// reports the database unhealthy while the schema has not been checked, and the background cycle
/// asks again until the database answers. The application pool never recycles on its own, so a
/// check given up on at startup would otherwise stay given up on for the life of the worker.
/// </para>
/// <para>
/// A late answer that is a mismatch stops the application, after the same Critical line the
/// startup refusal writes. The entry point then ends the process with the same exception the
/// startup refusal ends it with, so that the Windows Event Log carries the same entry, and IIS's
/// next start meets the startup refusal itself. There is one rule, and no half-running state.
/// </para>
/// </remarks>
public sealed partial class DatabaseSchemaCheck(
    IServiceScopeFactory scopes,
    IHostApplicationLifetime lifetime,
    StartupRefusal startupRefusal,
    ILogger<DatabaseSchemaCheck> logger)
{
    private const int Unanswered = 0;
    private const int Confirmed = 1;
    private const int Refused = 2;

    private int _outcome;
    private string? _refusal;

    /// <summary>
    /// Whether the database has not yet said what schema it carries: true until the first
    /// inspection that gets an answer. Readiness reports the database unhealthy meanwhile.
    /// </summary>
    public bool IsUnanswered => Volatile.Read(ref _outcome) is Unanswered;

    /// <summary>
    /// Checks the schema as the ACME Server starts. An unreachable database is logged and left to
    /// <see cref="CheckAgainAsync"/>; a mismatch fails the start.
    /// </summary>
    /// <exception cref="InvalidOperationException">
    /// The database carries a schema other than the one these binaries were built for.
    /// </exception>
    public async Task CheckAtStartupAsync(CancellationToken cancellationToken)
    {
        // Stryker disable once Boolean: no synchronization context here, so ConfigureAwait(true) is equivalent
        DatabaseSchemaState? state = await InspectAsync(Log.SchemaNotInspected, cancellationToken).ConfigureAwait(false);

        if (state is null)
        {
            return;
        }

        string description = state.Describe();

        if (!state.IsCurrent)
        {
            throw Refuse(description);
        }

        Volatile.Write(ref _outcome, Confirmed);
        Log.SchemaCurrent(logger, description);
    }

    /// <summary>
    /// Checks the schema again if the database has not answered yet, and does nothing once it has.
    /// A mismatch stops the application.
    /// </summary>
    /// <returns>Whether the database was asked: false once it has answered.</returns>
    public async Task<bool> CheckAgainAsync(CancellationToken cancellationToken)
    {
        if (!IsUnanswered)
        {
            return false;
        }

        // Stryker disable once Boolean: no synchronization context here, so ConfigureAwait(true) is equivalent
        DatabaseSchemaState? state = await InspectAsync(Log.SchemaStillNotInspected, cancellationToken).ConfigureAwait(false);

        if (state is null)
        {
            return true;
        }

        string description = state.Describe();

        if (!state.IsCurrent)
        {
            _ = Refuse(description);
            lifetime.StopApplication();

            return true;
        }

        Volatile.Write(ref _outcome, Confirmed);
        Log.SchemaConfirmed(logger, description);

        return true;
    }

    /// <summary>
    /// Ends the process the way the startup refusal does, once the host has stopped, if a late
    /// check found a mismatch. Called by the entry point after the host has run.
    /// </summary>
    /// <exception cref="InvalidOperationException">A late check found a mismatch.</exception>
    public void ThrowIfRefused()
    {
        if (Volatile.Read(ref _refusal) is string refusal)
        {
            throw new InvalidOperationException(refusal);
        }
    }

    /// <summary>What the database says it carries, or null when it could not be asked.</summary>
    private async Task<DatabaseSchemaState?> InspectAsync(
        Action<ILogger, Exception> logFailure,
        CancellationToken cancellationToken)
    {
        await using AsyncServiceScope scope = scopes.CreateAsyncScope();
        AcmeDbContext context = scope.ServiceProvider.GetRequiredService<AcmeDbContext>();

        try
        {
            // Stryker disable once Boolean: no synchronization context here, so ConfigureAwait(true) is equivalent
            return await DatabaseSchema.InspectAsync(context, cancellationToken).ConfigureAwait(false);
        }
        catch (Exception exception)
        {
            logFailure(logger, exception);

            return null;
        }
    }

    /// <summary>
    /// Writes the Critical line both refusals share, and the exception both end the process with.
    /// </summary>
    private InvalidOperationException Refuse(string description)
    {
        Volatile.Write(ref _outcome, Refused);
        Volatile.Write(ref _refusal, description);
        Log.SchemaMismatch(logger, description);
        startupRefusal.Report(StartupRefusalCause.DatabaseSchemaMismatch, description);

        return new InvalidOperationException(description);
    }

    private static partial class Log
    {
        [LoggerMessage(
            Level = LogLevel.Error,
            Message = "The database could not be asked what schema it carries, so the ACME Server is starting without " +
                "having checked it. It is asked again every background cycle until it answers, and the Readiness Report " +
                "shows the database unhealthy until then. If the database is reachable and this keeps happening, the " +
                "identity the ACME Server runs as may be missing the data access the installer grants it.")]
        public static partial void SchemaNotInspected(ILogger logger, Exception exception);

        [LoggerMessage(
            Level = LogLevel.Debug,
            Message = "The database still could not be asked what schema it carries; it is asked again next background cycle.")]
        public static partial void SchemaStillNotInspected(ILogger logger, Exception exception);

        [LoggerMessage(Level = LogLevel.Information, Message = "{Schema}")]
        public static partial void SchemaCurrent(ILogger logger, string schema);

        [LoggerMessage(
            Level = LogLevel.Information,
            Message = "The database has answered, and its schema is confirmed: {Schema}")]
        public static partial void SchemaConfirmed(ILogger logger, string schema);

        [LoggerMessage(
            Level = LogLevel.Critical,
            Message = "The ACME Server does not run against this database: {Schema}")]
        public static partial void SchemaMismatch(ILogger logger, string schema);
    }
}
